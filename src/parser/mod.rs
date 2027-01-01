//! Two-phase parser and semantic analyzer for the FrameAssembly domain-specific language.
//!
//! This module implements the syntactic parser and semantic validation pipeline for FrameAssembly
//! `.frasm` specifications using `winnow` parser combinators. Phase 1 consumes a spanned lexical
//! token [`Stream`] produced by [`crate::lexer::lex`] and constructs a strongly typed Abstract
//! Syntax Tree ([`Program`], [`HostDef`], [`FlowDef`], [`FrameStatement`]) via protocol-scoped
//! statement modifier dispatch. Phase 2 executes [`validate_semantics`] to verify endpoint IP
//! family homogeneity, field numeric ranges, duplicate declaration invariants, and cross-protocol
//! modifier rules before bytecode emission.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::IpAddr;
use core::str::FromStr;

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err, repeat, separated};
use winnow::error::{ContextError, ErrMode};
use winnow::prelude::*;
use winnow::token::any;

use crate::ast::*;
use crate::error::CompilerError;
use crate::lexer::Token;

pub(crate) mod apply;
pub(crate) mod config;
pub(crate) mod fields;
pub(crate) mod ident;
pub(crate) mod l2;
pub(crate) mod l3;
pub(crate) mod l4;
pub(crate) mod l7;
pub(crate) mod schema;
pub(crate) mod statement;
pub(crate) mod validation;

#[cfg(test)]
mod tests;

pub use config::{RESERVED_STDLIB_FLOWS, is_reserved_stdlib_flow};
pub(crate) use fields::ParsedField;
pub use ident::unescape_string;
pub(crate) use ident::{parse_any_str, parse_ident, parse_spanned_ident};
pub(crate) use statement::parse_frame_statement_with_context;
pub use validation::{
    CompileLimits, protocol_requires_ip, validate_semantics, validate_semantics_with_limits,
};

/// A stream of lexical tokens mapped to their source spans and zero-copy source slices.
///
/// Used extensively throughout the parser combinators.
pub type Stream<'i, 'a> = &'i [crate::lexer::SpannedSliceToken<'a>];

/// Maximum permitted nesting depth for `copies` / `iterations` blocks.
const MAX_REPEAT_NESTING_DEPTH: usize = 64;

/// Helper to match a specific token, returning the token and its source span.
pub(crate) fn tag<'i, 'a: 'i>(
    expected: Token<'a>,
) -> impl Parser<Stream<'i, 'a>, (Token<'a>, core::ops::Range<usize>), ErrMode<ContextError>> {
    any.verify_map(
        move |(t, span, _): (Token<'a>, core::ops::Range<usize>, &'a str)| {
            if t == expected { Some((t, span)) } else { None }
        },
    )
}

/// Matches any built-in keyword token whose source slice matches one of `expected`.
pub(crate) fn tag_kw_any<'i, 'a: 'i>(
    expected: &'static [&'static str],
) -> impl Parser<Stream<'i, 'a>, (Token<'a>, core::ops::Range<usize>), ErrMode<ContextError>> {
    any.verify_map(
        move |(t, span, slice): (Token<'a>, core::ops::Range<usize>, &'a str)| {
            if t.is_keyword() && expected.contains(&slice) {
                Some((t, span))
            } else {
                None
            }
        },
    )
}

/// Helper to parse a raw string literal token and extract its inner value without quotes,
/// validating escape sequences before returning.
pub(crate) fn parse_raw_string_lit<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<&'a str> {
    let saved = *input;
    let (t, _, _) = any
        .verify(|(t, _, _)| matches!(t, Token::StringLit(_)))
        .parse_next(input)?;
    let inner = match t {
        Token::StringLit(s) => s
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(s),
        _ => unreachable!(),
    };
    if ident::unescape_bytes(inner).is_err() {
        *input = saved;
        return Err(winnow::error::ErrMode::Cut(ContextError::new()));
    }
    Ok(inner)
}

/// Parses a raw hex payload string into bytes.
pub(crate) fn parse_hex_payload<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<Vec<u8>> {
    let raw = parse_raw_string_lit(input)?;
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if !clean.is_ascii() || !clean.len().is_multiple_of(2) {
        return Err(winnow::error::ErrMode::Cut(ContextError::new()));
    }
    let mut bytes = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let pair_str = core::str::from_utf8(pair)
            .map_err(|_| winnow::error::ErrMode::Cut(ContextError::new()))?;
        let byte = u8::from_str_radix(pair_str, 16)
            .map_err(|_| winnow::error::ErrMode::Cut(ContextError::new()))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

/// Helper to parse a string value that might be a quoted string, an identifier, or a keyword.
pub(crate) fn parse_str_val<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<&'a str> {
    alt((parse_raw_string_lit, parse_ident)).parse_next(input)
}

/// Helper to parse raw hex bytes from either a hex string or hex numeric literal.
pub(crate) fn parse_hex_bytes<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<Vec<u8>> {
    alt((
        parse_hex_payload,
        parse_u64.map(|value| {
            let be_bytes = value.to_be_bytes();
            let leading = be_bytes.iter().take_while(|&&octet| octet == 0).count();
            if leading == 8 {
                alloc::vec![0]
            } else {
                be_bytes[leading..].to_vec()
            }
        }),
    ))
    .parse_next(input)
}

/// Parses an IP address from a token stream, returning both the IP and its source span.
pub(crate) fn parse_spanned_ip<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<(IpAddr, (usize, usize))> {
    any.verify_map(
        |(t, span, _): (Token<'a>, core::ops::Range<usize>, &'a str)| {
            let ip = match t {
                Token::IpAddress(s) | Token::OidStr(s) => IpAddr::from_str(s).ok(),
                _ => None,
            }?;
            Some((ip, (span.start, span.end - span.start)))
        },
    )
    .parse_next(input)
}

/// Parses an IP address from a token stream.
pub(crate) fn parse_ip<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<IpAddr> {
    parse_spanned_ip.map(|(ip, _)| ip).parse_next(input)
}

/// Parses a MAC address string in colon (`00:1a:2b:3c:4d:5e`), hyphen (`00-1A-2B-3C-4D-5E`),
/// or Cisco dotted-quad (`001a.2b3c.4d5e`) format into a 6-byte array.
pub(crate) fn parse_mac_bytes(s: &str) -> Option<[u8; 6]> {
    if s.contains(':') || s.contains('-') {
        let sep = if s.contains(':') { ':' } else { '-' };
        let mut mac = [0u8; 6];
        let mut count = 0usize;
        for part in s.split(sep) {
            if count >= 6 || part.is_empty() || part.len() > 2 {
                return None;
            }
            mac[count] = u8::from_str_radix(part, 16).ok()?;
            count += 1;
        }
        (count == 6).then_some(mac)
    } else if s.contains('.') {
        let mut mac = [0u8; 6];
        let mut count = 0usize;
        for part in s.split('.') {
            if count >= 3 || part.len() != 4 {
                return None;
            }
            let word = u16::from_str_radix(part, 16).ok()?;
            let [hi, lo] = word.to_be_bytes();
            mac[count * 2] = hi;
            mac[count * 2 + 1] = lo;
            count += 1;
        }
        (count == 3).then_some(mac)
    } else {
        None
    }
}

/// Parses a MAC address from a token stream.
pub(crate) fn parse_mac<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<[u8; 6]> {
    any.verify_map(|(t, _, _)| {
        if let Token::MacAddress(s) = t {
            parse_mac_bytes(s)
        } else {
            None
        }
    })
    .parse_next(input)
}

/// Parses a `u8` integer supporting decimal and hex.
pub(crate) fn parse_u8<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<u8> {
    any.verify_map(|(t, _, _)| {
        if let Token::Number(s) = t {
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u8::from_str_radix(hex, 16).ok()
            } else {
                u8::from_str(s).ok()
            }
        } else {
            None
        }
    })
    .parse_next(input)
}

/// Parses a `u16` integer supporting decimal and hex.
pub(crate) fn parse_u16<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<u16> {
    any.verify_map(|(t, _, _)| {
        if let Token::Number(s) = t {
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u16::from_str_radix(hex, 16).ok()
            } else {
                u16::from_str(s).ok()
            }
        } else {
            None
        }
    })
    .parse_next(input)
}

/// Parses a `u32` integer and returns its span, supporting decimal and hex.
pub(crate) fn parse_spanned_u32<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<(u32, (usize, usize))> {
    any.verify_map(
        |(t, span, _): (Token<'a>, core::ops::Range<usize>, &'a str)| {
            if let Token::Number(s) = t {
                let val = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    u32::from_str(s).ok()
                }?;
                Some((val, (span.start, span.end - span.start)))
            } else {
                None
            }
        },
    )
    .parse_next(input)
}

/// Parses a `u32` integer.
pub(crate) fn parse_u32<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<u32> {
    parse_spanned_u32.map(|(v, _)| v).parse_next(input)
}

/// Parses an `i8` signed integer (`-128..=127`), supporting decimal and signed hex literals.
pub(crate) fn parse_i8<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<i8> {
    any.verify_map(|(t, _, _)| match t {
        Token::Number(s) => config::parse_i128_str(s).and_then(|v| i8::try_from(v).ok()),
        _ => None,
    })
    .parse_next(input)
}

/// Parses an `i16` signed integer (`-32768..=32767`), supporting decimal and signed hex literals.
pub(crate) fn parse_i16<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<i16> {
    any.verify_map(|(t, _, _)| match t {
        Token::Number(s) => config::parse_i128_str(s).and_then(|v| i16::try_from(v).ok()),
        _ => None,
    })
    .parse_next(input)
}

/// Parses an `i32` signed integer, supporting decimal and signed hex literals.
pub(crate) fn parse_i32<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<i32> {
    any.verify_map(|(t, _, _)| match t {
        Token::Number(s) => config::parse_i128_str(s).and_then(|v| i32::try_from(v).ok()),
        _ => None,
    })
    .parse_next(input)
}

/// Parses an `i64` signed integer, supporting decimal and signed hex literals.
pub(crate) fn parse_i64<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<i64> {
    any.verify_map(|(t, _, _)| match t {
        Token::Number(s) => config::parse_i128_str(s).and_then(|v| i64::try_from(v).ok()),
        _ => None,
    })
    .parse_next(input)
}

/// Parses a `u64` unsigned integer.
pub(crate) fn parse_u64<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<u64> {
    any.verify_map(|(t, _, _)| {
        if let Token::Number(s) = t {
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                u64::from_str(s).ok()
            }
        } else {
            None
        }
    })
    .parse_next(input)
}

/// Parses a `host` block definition supporting `ip`, `ipv4 <v4|random>`, `ipv6 <v6|random>`,
/// and `mac <literal|random|other_host>` while rejecting reserved host names and duplicates.
pub(crate) fn parse_host_def<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<HostDef<'a>> {
    let (_, host_kw_span) = tag(Token::Host).parse_next(input)?;
    let name_saved = *input;
    let name_spanned = cut_err(parse_spanned_ident).parse_next(input)?;
    if config::is_reserved_host_name(name_spanned.node) {
        *input = name_saved;
        return Err(ErrMode::Cut(ContextError::new()));
    }
    let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;

    let mut ip = None;
    let mut ip_spec = None;
    let mut mac = None;
    let mut mac_spec = None;

    loop {
        let saved = *input;
        match input.first().map(|(t, _, _)| t) {
            Some(Token::Ip) => {
                if ip_spec.is_some() {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                *input = &input[1..];
                let val_saved = *input;
                if matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("random"))) {
                    *input = &input[1..];
                    if config::is_cidr_triple(input) {
                        let cidr_saved = *input;
                        let cidr = match config::parse_cidr_strict(input) {
                            Ok(c) => c,
                            Err(_) => {
                                *input = cidr_saved;
                                return Err(ErrMode::Cut(ContextError::new()));
                            }
                        };
                        ip_spec = Some(HostIpSpec::RandomSubnet(cidr));
                    } else {
                        ip_spec = Some(HostIpSpec::RandomDefaultV4);
                    }
                } else {
                    let parsed_ip = match parse_ip(input) {
                        Ok(p) => p,
                        Err(_) => {
                            *input = val_saved;
                            return Err(ErrMode::Cut(ContextError::new()));
                        }
                    };
                    ip = Some(parsed_ip);
                    ip_spec = Some(HostIpSpec::Literal(parsed_ip));
                }
            }
            Some(Token::Kw("ipv4")) => {
                if ip_spec.is_some() {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                *input = &input[1..];
                let val_saved = *input;
                if matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("random"))) {
                    *input = &input[1..];
                    if config::is_cidr_triple(input) {
                        let cidr_saved = *input;
                        let cidr = match config::parse_cidr_strict(input) {
                            Ok(c) => c,
                            Err(_) => {
                                *input = cidr_saved;
                                return Err(ErrMode::Cut(ContextError::new()));
                            }
                        };
                        if !cidr.addr.is_ipv4() {
                            *input = cidr_saved;
                            return Err(ErrMode::Cut(ContextError::new()));
                        }
                        ip_spec = Some(HostIpSpec::RandomSubnet(cidr));
                    } else {
                        ip_spec = Some(HostIpSpec::RandomV4);
                    }
                } else {
                    let parsed_ip = cut_err(parse_ip).parse_next(input)?;
                    if !parsed_ip.is_ipv4() {
                        *input = val_saved;
                        return Err(ErrMode::Cut(ContextError::new()));
                    }
                    ip = Some(parsed_ip);
                    ip_spec = Some(HostIpSpec::Literal(parsed_ip));
                }
            }
            Some(Token::Kw("ipv6")) => {
                if ip_spec.is_some() {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                *input = &input[1..];
                let val_saved = *input;
                if matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("random"))) {
                    *input = &input[1..];
                    if config::is_cidr_triple(input) {
                        let cidr_saved = *input;
                        let cidr = match config::parse_cidr_strict(input) {
                            Ok(c) => c,
                            Err(_) => {
                                *input = cidr_saved;
                                return Err(ErrMode::Cut(ContextError::new()));
                            }
                        };
                        if !cidr.addr.is_ipv6() {
                            *input = cidr_saved;
                            return Err(ErrMode::Cut(ContextError::new()));
                        }
                        ip_spec = Some(HostIpSpec::RandomSubnet(cidr));
                    } else {
                        ip_spec = Some(HostIpSpec::RandomV6);
                    }
                } else {
                    let parsed_ip = cut_err(parse_ip).parse_next(input)?;
                    if !parsed_ip.is_ipv6() {
                        *input = val_saved;
                        return Err(ErrMode::Cut(ContextError::new()));
                    }
                    ip = Some(parsed_ip);
                    ip_spec = Some(HostIpSpec::Literal(parsed_ip));
                }
            }
            Some(Token::Mac) => {
                if mac_spec.is_some() {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                *input = &input[1..];
                let val_saved = *input;
                if matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("random"))) {
                    *input = &input[1..];
                    mac_spec = Some(HostMacSpec::Random);
                } else if matches!(input.first().map(|(t, _, _)| t), Some(Token::MacAddress(_))) {
                    let parsed_mac = cut_err(parse_mac).parse_next(input)?;
                    mac = Some(parsed_mac);
                    mac_spec = Some(HostMacSpec::Literal(parsed_mac));
                } else if let Ok(alias) = parse_spanned_ident(input) {
                    if config::is_reserved_host_name(alias.node) {
                        *input = val_saved;
                        return Err(ErrMode::Cut(ContextError::new()));
                    }
                    mac_spec = Some(HostMacSpec::Alias(alias.node, alias.span));
                } else {
                    *input = val_saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
            }
            _ => break,
        }
    }

    let saved_before_rbrace = *input;
    let (_, rbrace_span) = cut_err(tag(Token::RBrace)).parse_next(input)?;

    if ip_spec.is_some() || mac_spec.is_some() {
        Ok(HostDef {
            name: name_spanned.node,
            ip,
            mac,
            ip_spec,
            mac_spec,
            host_order_index: None,
            span: (host_kw_span.start, rbrace_span.end - host_kw_span.start),
        })
    } else {
        *input = saved_before_rbrace;
        Err(ErrMode::Cut(ContextError::new()))
    }
}

/// Parses a packet direction arrow (`->` or `<-`).
pub(crate) fn parse_direction<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<Direction> {
    alt((
        tag(Token::RightArrow).value(Direction::LeftToRight),
        tag(Token::LeftArrow).value(Direction::RightToLeft),
    ))
    .parse_next(input)
}

/// Parses a statement inside a `flow` body (`frame`, `invocation`, `wait`, `copies`, or `iterations`).
#[allow(
    dead_code,
    reason = "retained for unit tests without raw source context"
)]
pub(crate) fn parse_flow_statement<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<FlowStatement<'a>> {
    parse_flow_statement_depth(input, 0, "", &[])
}

/// Depth-bounded recursive parser for [`FlowStatement`] items (`<= 64` nested block levels).
fn parse_flow_statement_depth<'i, 'a>(
    input: &mut Stream<'i, 'a>,
    depth: usize,
    full_src: &'a str,
    flow_params: &[&'a str],
) -> PResult<FlowStatement<'a>> {
    match input.first().map(|(t, _, _)| t) {
        Some(Token::Wait) => {
            let (_, wait_span) = tag(Token::Wait).parse_next(input)?;
            if matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("random"))) {
                if input.get(1).is_some_and(|(t, _, _)| *t == Token::DotDot) {
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let rand_end = input[0].1.end;
                *input = &input[1..];
                return Ok(FlowStatement::Wait {
                    duration_ns: None,
                    random: true,
                    span: (wait_span.start, rand_end.saturating_sub(wait_span.start)),
                });
            }
            let val_saved = *input;
            let duration_ns = cut_err(config::parse_duration_ns).parse_next(input)?;
            let consumed = val_saved.len().saturating_sub(input.len());
            let end = if consumed > 0 {
                val_saved[consumed - 1].1.end
            } else {
                wait_span.end
            };
            Ok(FlowStatement::Wait {
                duration_ns: Some(duration_ns),
                random: false,
                span: (wait_span.start, end.saturating_sub(wait_span.start)),
            })
        }
        Some(Token::Copies) => {
            if depth >= MAX_REPEAT_NESTING_DEPTH {
                return Err(ErrMode::Cut(ContextError::new()));
            }
            let (_, rep_span) = tag(Token::Copies).parse_next(input)?;
            if matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("random"))) {
                return Err(ErrMode::Cut(ContextError::new()));
            }
            let count = cut_err(parse_u64).parse_next(input)?;
            let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;
            let body: Vec<FlowStatement<'a>> =
                cut_err(repeat(0.., move |i: &mut Stream<'i, 'a>| {
                    parse_flow_statement_depth(i, depth + 1, full_src, flow_params)
                }))
                .parse_next(input)?;
            let (_, rbrace_span) = cut_err(tag(Token::RBrace)).parse_next(input)?;
            Ok(FlowStatement::Copies {
                count,
                body,
                span: (rep_span.start, rbrace_span.end - rep_span.start),
            })
        }
        Some(Token::Iterations) => {
            if depth >= MAX_REPEAT_NESTING_DEPTH {
                return Err(ErrMode::Cut(ContextError::new()));
            }
            let (_, it_span) = tag(Token::Iterations).parse_next(input)?;
            if matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("random"))) {
                return Err(ErrMode::Cut(ContextError::new()));
            }
            let count = cut_err(parse_u64).parse_next(input)?;
            let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;
            let body: Vec<FlowStatement<'a>> =
                cut_err(repeat(0.., move |i: &mut Stream<'i, 'a>| {
                    parse_flow_statement_depth(i, depth + 1, full_src, flow_params)
                }))
                .parse_next(input)?;
            let (_, rbrace_span) = cut_err(tag(Token::RBrace)).parse_next(input)?;
            Ok(FlowStatement::Iterations {
                count,
                body,
                span: (it_span.start, rbrace_span.end - it_span.start),
            })
        }
        _ if input.len() >= 2 && matches!(input[1].0, Token::RightArrow | Token::LeftArrow) => {
            parse_frame_statement_with_context(input, full_src, flow_params)
                .map(|f| FlowStatement::Frame(alloc::boxed::Box::new(f)))
        }
        _ => parse_template_invocation(input).map(FlowStatement::Invocation),
    }
}

/// Parses a single `flow` parameter declaration (`[type] name`), keeping bare type keywords
/// usable as untyped parameter names when followed immediately by `,` or `)`.
fn parse_flow_param<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<FlowParam<'a>> {
    if input.len() >= 2
        && let Some(kw) = input[0].0.as_keyword()
        && let Some(param_ty) = config::param_type_from_kw(kw)
        && !matches!(
            input[1].0,
            Token::Comma
                | Token::RParen
                | Token::LBrace
                | Token::RBrace
                | Token::LParen
                | Token::RightArrow
                | Token::LeftArrow
                | Token::DotDot
                | Token::Slash
                | Token::StringLit(_)
                | Token::IpAddress(_)
                | Token::MacAddress(_)
                | Token::OidStr(_)
                | Token::Number(_)
        )
    {
        let ty_start = input[0].1.start;
        *input = &input[1..];
        let name = cut_err(parse_spanned_ident).parse_next(input)?;
        return Ok(FlowParam {
            ty: Some(param_ty),
            name: name.node,
            span: (
                ty_start,
                (name.span.0 + name.span.1).saturating_sub(ty_start),
            ),
        });
    }
    let name = parse_spanned_ident(input)?;
    Ok(FlowParam {
        ty: None,
        name: name.node,
        span: name.span,
    })
}

/// Parses a `flow` block definition with optional parameter type prefixes and precision `cut_err`.
pub(crate) fn parse_flow_def_with_src<'i, 'a>(
    input: &mut Stream<'i, 'a>,
    full_src: &'a str,
) -> PResult<FlowDef<'a>> {
    let (_, flow_kw_span) = tag(Token::Flow).parse_next(input)?;
    let name = cut_err(parse_spanned_ident).parse_next(input)?;
    let _ = cut_err(tag(Token::LParen)).parse_next(input)?;

    let typed_params: Vec<FlowParam<'a>> =
        cut_err(separated(0.., parse_flow_param, tag(Token::Comma))).parse_next(input)?;
    let params: Vec<&'a str> = typed_params.iter().map(|p| p.name).collect();

    let _ = cut_err(tag(Token::RParen)).parse_next(input)?;
    let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;

    let body: Vec<FlowStatement<'a>> = cut_err(repeat(0.., |i: &mut Stream<'i, 'a>| {
        parse_flow_statement_depth(i, 0, full_src, &params)
    }))
    .parse_next(input)?;

    let (_, rbrace_span) = cut_err(tag(Token::RBrace)).parse_next(input)?;

    let statements: Vec<FrameStatement<'a>> = body
        .iter()
        .filter_map(|item| match item {
            FlowStatement::Frame(stmt) => Some((**stmt).clone()),
            _ => None,
        })
        .collect();

    Ok(FlowDef {
        name: name.node,
        params,
        typed_params,
        statements,
        body,
        span: (flow_kw_span.start, rbrace_span.end - flow_kw_span.start),
    })
}

/// Parses a `flow` block definition without raw source slicing context.
#[allow(dead_code, reason = "retained for direct parser unit tests")]
pub(crate) fn parse_flow_def<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<FlowDef<'a>> {
    parse_flow_def_with_src(input, "")
}

/// Parses a single argument passed to a flow invocation (variable, literal, `random`, or `a..b` range).
pub(crate) fn parse_argument<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<Argument<'a>> {
    let Some((tok, span0, slice)) = input.first().cloned() else {
        return Err(ErrMode::Backtrack(ContextError::new()));
    };

    // `random` (forbid `random..*`)
    if tok == Token::Kw("random") {
        if input.get(1).is_some_and(|(t, _, _)| *t == Token::DotDot) {
            return Err(ErrMode::Cut(ContextError::new()));
        }
        *input = &input[1..];
        return Ok(Argument::Random);
    }

    // Reject duration ranges (`1ms..10ms`, `1h..2h`, `1d..2d`)
    if input.len() >= 4
        && matches!(tok, Token::Number(_))
        && config::is_duration_unit(input[1].0)
        && input[2].0 == Token::DotDot
    {
        return Err(ErrMode::Cut(ContextError::new()));
    }

    // Inclusive `start..end` range argument
    if input.len() >= 3 && input[1].0 == Token::DotDot {
        let mut cursor = *input;
        let Ok(start) = config::parse_range_bound(&mut cursor) else {
            return Err(ErrMode::Cut(ContextError::new()));
        };
        if !matches!(cursor.first().map(|(t, _, _)| t), Some(Token::DotDot)) {
            *input = cursor;
            return Err(ErrMode::Cut(ContextError::new()));
        }
        cursor = &cursor[1..];
        let end_before = cursor;
        let Ok(end) = config::parse_range_bound(&mut cursor) else {
            *input = end_before;
            return Err(ErrMode::Cut(ContextError::new()));
        };
        let span = (span0.start, end_before[0].1.end.saturating_sub(span0.start));
        *input = cursor;
        return Ok(Argument::Range {
            start: alloc::boxed::Box::new(start),
            end: alloc::boxed::Box::new(end),
            span,
        });
    }

    // CIDR literal (`<ip>/<len>`)
    if config::is_cidr_triple(input) {
        let cidr = config::parse_cidr_strict(input)?;
        return Ok(Argument::Cidr(cidr));
    }

    // Duration literal (`5ms`, `2h`, `1d`)
    if matches!(tok, Token::Number(_))
        && input
            .get(1)
            .is_some_and(|(next, _, _)| config::is_duration_unit(*next))
    {
        let ns = cut_err(config::parse_duration_ns).parse_next(input)?;
        return Ok(Argument::DurationNs(ns));
    }

    match tok {
        Token::Number(_) => {
            let val =
                config::parse_i128_str(slice).ok_or_else(|| ErrMode::Cut(ContextError::new()))?;
            *input = &input[1..];
            Ok(Argument::Int(val))
        }
        Token::IpAddress(_) => {
            let ip = IpAddr::from_str(slice).map_err(|_| ErrMode::Cut(ContextError::new()))?;
            *input = &input[1..];
            Ok(Argument::Ip(ip))
        }
        Token::MacAddress(_) => {
            let mac = parse_mac_bytes(slice).ok_or_else(|| ErrMode::Cut(ContextError::new()))?;
            *input = &input[1..];
            Ok(Argument::Mac(mac))
        }
        Token::OidStr(_) => {
            *input = &input[1..];
            Ok(Argument::Oid(slice))
        }
        Token::StringLit(_) => {
            let raw = parse_raw_string_lit(input)?;
            let text = unescape_string(raw).map_err(|_| ErrMode::Cut(ContextError::new()))?;
            Ok(Argument::Text(text))
        }
        Token::Kw("hex")
            if input
                .get(1)
                .is_some_and(|(next, _, _)| matches!(next, Token::StringLit(_))) =>
        {
            *input = &input[1..];
            let bytes = cut_err(parse_hex_payload).parse_next(input)?;
            Ok(Argument::Hex(bytes))
        }
        _ => {
            if let Some(kw) = tok.as_keyword()
                && let Some(meta) = registry::protocol_by_keyword(kw)
                && !input
                    .get(1)
                    .is_some_and(|(next, _, _)| *next == Token::DotDot)
            {
                *input = &input[1..];
                Ok(Argument::Protocol(meta.protocol))
            } else {
                parse_ident(input).map(Argument::Variable)
            }
        }
    }
}

/// Parses a flow invocation (e.g. `tcp_handshake(client, server)`).
pub(crate) fn parse_template_invocation<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<TemplateInvocation<'a>> {
    let name_spanned = parse_spanned_ident(input)?;
    let _ = tag(Token::LParen).parse_next(input)?;

    let args: Vec<Argument<'a>> =
        cut_err(separated(0.., parse_argument, tag(Token::Comma))).parse_next(input)?;

    let (_, rparen_span) = cut_err(tag(Token::RParen)).parse_next(input)?;
    Ok(TemplateInvocation {
        name: name_spanned.node,
        args,
        span: (name_spanned.span.0, rparen_span.end - name_spanned.span.0),
    })
}

/// Parses a statement inside the `capture` block (`invocation`, `frame`, `wait`, `copies`, or `iterations`).
#[allow(dead_code, reason = "retained for direct parser unit tests")]
pub(crate) fn parse_run_statement<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<RunStatement<'a>> {
    parse_run_statement_depth(input, 0, "")
}

/// Depth-bounded recursive parser for [`RunStatement`] items (`<= 64` nested block levels).
fn parse_run_statement_depth<'i, 'a>(
    input: &mut Stream<'i, 'a>,
    depth: usize,
    full_src: &'a str,
) -> PResult<RunStatement<'a>> {
    match input.first().map(|(t, _, _)| t) {
        Some(Token::Wait) => {
            let (_, wait_span) = tag(Token::Wait).parse_next(input)?;
            if matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("random"))) {
                if input.get(1).is_some_and(|(t, _, _)| *t == Token::DotDot) {
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let rand_end = input[0].1.end;
                *input = &input[1..];
                return Ok(RunStatement::Wait {
                    duration_ns: None,
                    random: true,
                    span: (wait_span.start, rand_end.saturating_sub(wait_span.start)),
                });
            }
            let val_saved = *input;
            let duration_ns = cut_err(config::parse_duration_ns).parse_next(input)?;
            let consumed = val_saved.len().saturating_sub(input.len());
            let end = if consumed > 0 {
                val_saved[consumed - 1].1.end
            } else {
                wait_span.end
            };
            Ok(RunStatement::Wait {
                duration_ns: Some(duration_ns),
                random: false,
                span: (wait_span.start, end.saturating_sub(wait_span.start)),
            })
        }
        Some(Token::Copies) => {
            if depth >= MAX_REPEAT_NESTING_DEPTH {
                return Err(ErrMode::Cut(ContextError::new()));
            }
            let (_, rep_span) = tag(Token::Copies).parse_next(input)?;
            if matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("random"))) {
                return Err(ErrMode::Cut(ContextError::new()));
            }
            let count = cut_err(parse_u64).parse_next(input)?;
            let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;
            let body: Vec<RunStatement<'a>> =
                cut_err(repeat(0.., move |i: &mut Stream<'i, 'a>| {
                    parse_run_statement_depth(i, depth + 1, full_src)
                }))
                .parse_next(input)?;
            let (_, rbrace_span) = cut_err(tag(Token::RBrace)).parse_next(input)?;
            Ok(RunStatement::Copies {
                count,
                body,
                span: (rep_span.start, rbrace_span.end - rep_span.start),
            })
        }
        Some(Token::Iterations) => {
            if depth >= MAX_REPEAT_NESTING_DEPTH {
                return Err(ErrMode::Cut(ContextError::new()));
            }
            let (_, it_span) = tag(Token::Iterations).parse_next(input)?;
            if matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("random"))) {
                return Err(ErrMode::Cut(ContextError::new()));
            }
            let count = cut_err(parse_u64).parse_next(input)?;
            let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;
            let body: Vec<RunStatement<'a>> =
                cut_err(repeat(0.., move |i: &mut Stream<'i, 'a>| {
                    parse_run_statement_depth(i, depth + 1, full_src)
                }))
                .parse_next(input)?;
            let (_, rbrace_span) = cut_err(tag(Token::RBrace)).parse_next(input)?;
            Ok(RunStatement::Iterations {
                count,
                body,
                span: (it_span.start, rbrace_span.end - it_span.start),
            })
        }
        _ if input.len() >= 2 && matches!(input[1].0, Token::RightArrow | Token::LeftArrow) => {
            parse_frame_statement_with_context(input, full_src, &[])
                .map(|f| RunStatement::Frame(alloc::boxed::Box::new(f)))
        }
        _ => parse_template_invocation(input).map(RunStatement::Invocation),
    }
}

/// Parses the entire `capture` block with precision `cut_err`.
pub(crate) fn parse_compile_block_with_src<'i, 'a>(
    input: &mut Stream<'i, 'a>,
    full_src: &'a str,
) -> PResult<Vec<RunStatement<'a>>> {
    let _ = tag(Token::Capture).parse_next(input)?;
    let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;
    let statements: Vec<RunStatement<'a>> = cut_err(repeat(0.., |i: &mut Stream<'i, 'a>| {
        parse_run_statement_depth(i, 0, full_src)
    }))
    .parse_next(input)?;
    let _ = cut_err(tag(Token::RBrace)).parse_next(input)?;
    Ok(statements)
}

/// Represents a top-level construct parsed from the file.
pub(crate) enum TopLevel<'a> {
    /// An optional `config { ... }` block.
    Config(ConfigBlock<'a>),
    /// A host definition.
    Host(HostDef<'a>),
    /// A flow definition.
    Flow(FlowDef<'a>),
    /// The `capture` block.
    Compile(Vec<RunStatement<'a>>),
}

/// Parses a single top-level construct (`config`, `host`, `flow`, or `capture`).
fn parse_top_level_with_src<'i, 'a>(
    input: &mut Stream<'i, 'a>,
    full_src: &'a str,
) -> PResult<TopLevel<'a>> {
    match input.first().map(|(t, _, _)| t) {
        Some(Token::Kw("config")) => config::parse_config_block(input).map(TopLevel::Config),
        Some(Token::Host) => parse_host_def(input).map(TopLevel::Host),
        Some(Token::Flow) => parse_flow_def_with_src(input, full_src).map(TopLevel::Flow),
        Some(Token::Capture) => {
            parse_compile_block_with_src(input, full_src).map(TopLevel::Compile)
        }
        _ => Err(ErrMode::Backtrack(ContextError::new())),
    }
}

/// Parses all top-level constructs and constructs a [`Program`] (optionally allowing library files).
pub(crate) fn parse_all_with_mode<'i, 'a>(
    input: &mut Stream<'i, 'a>,
    full_src: &'a str,
    allow_library: bool,
) -> PResult<Program<'a>> {
    let mut cfg: Option<ConfigBlock<'a>> = None;
    let mut hosts = Vec::new();
    let mut flows = Vec::new();
    let mut compile_block = None;

    while !input.is_empty() {
        let saved = *input;
        let tl = cut_err(|i: &mut Stream<'i, 'a>| parse_top_level_with_src(i, full_src))
            .parse_next(input)?;
        match tl {
            TopLevel::Config(c) => {
                if cfg.is_some() {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                cfg = Some(c);
            }
            TopLevel::Host(mut h) => {
                h.host_order_index = Some(hosts.len());
                hosts.push(h);
            }
            TopLevel::Flow(f) => flows.push(f),
            TopLevel::Compile(c) => {
                if compile_block.is_some() {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                compile_block = Some(c);
            }
        }
    }

    let is_library = compile_block.is_none();
    if is_library && !allow_library {
        return Err(ErrMode::Cut(ContextError::new()));
    }

    Ok(Program {
        config: cfg.unwrap_or_default(),
        hosts,
        flows,
        compile_block: compile_block.unwrap_or_default(),
        is_library,
        warnings: Vec::new(),
    })
}

/// Tracks which top-level block the parser was inside when a syntax error occurred.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EnclosingBlock<'a> {
    /// Outside any top-level block.
    None,
    /// Inside `config { ... }`.
    Config,
    /// Inside `host <name> { ... }`.
    Host {
        /// Declared host name.
        name: &'a str,
        /// Whether an `ip`/`ipv4`/`ipv6` or `mac` field has been seen inside this `host` block.
        has_ip_or_mac: bool,
    },
    /// Inside `flow <name>(...) { ... }`.
    Flow,
    /// Inside `capture { ... }`.
    Compile,
}

/// Maps common networking muscle-memory aliases to canonical `.frasm` modifier keywords.
fn suggest_modifier_alias(lower: &str) -> Option<&'static str> {
    match lower {
        "sport" | "source_port" | "sourceport" | "srcprot" => Some("srcport"),
        "dport" | "dest_port" | "destport" | "destination_port" | "dstprot" => Some("dstport"),
        "ackno" | "ack_number" | "acknumber" | "acknowledgment" => Some("acknum"),
        "seq_num" | "seqnum" | "seqno" | "sequence_number" => Some("seq"),
        "hoplimit" | "hop_limit" | "hlim" => Some("ttl"),
        "tos" | "traffic_class" | "trafficclass" | "tclass" => Some("dscp"),
        "cos" | "dot1p" => Some("pcp"),
        "vlan_id" | "vlanid" | "vid" => Some("vlan"),
        "svlan" | "outer_vlan" | "outervlan" => Some("qinq"),
        "cvlan" | "inner_vlan_id" | "innervlanid" => Some("innervlan"),
        "request_id" | "requestid" => Some("reqid"),
        "boots" => Some("engineboots"),
        "dest_mac" | "destmac" => Some("dstmac"),
        "dest_ip" | "destip" => Some("dstip"),
        "paylaod" | "paylod" => Some("payload"),
        _ => None,
    }
}

/// Returns `true` when universal modifier `cand` is semantically compatible with `meta`.
fn is_universal_compatible_with(meta: &registry::ProtocolMeta, cand: &str) -> bool {
    match cand {
        "srcport" | "dstport" | "dscp" | "ecn" | "ttl" | "flowlabel" | "ipid" | "df" | "mf"
        | "fragoffset" | "routeralert" | "badipchecksum" | "nextheader" | "badchecksum" => {
            meta.requires_ip() || matches!(meta.transport, registry::TransportClass::L2OptionalUdp)
        }
        "transport" => {
            meta.supports_transport(TransportProto::Tcp)
                || meta.supports_transport(TransportProto::Udp)
                || meta.supports_transport(TransportProto::Sctp)
        }
        "nochecksum" => {
            meta.protocol == Protocol::Udp
                || (!meta.default_tcp && !meta.is_native_sctp() && meta.requires_ip())
                || meta.supports_transport(TransportProto::Udp)
        }
        "win" | "window" | "urgent" | "mss" | "wscale" | "sackperm" | "sackblock" | "tsval"
        | "tsecr" | "tcpmd5" | "tfo" | "tcpao" | "mptcp" | "syn" | "ack" | "fin" | "rst"
        | "psh" | "urg" | "ece" | "cwr" | "acknum" => {
            meta.protocol == Protocol::Tcp
                || meta.default_tcp
                || meta.supports_transport(TransportProto::Tcp)
                || (cand == "acknum" && meta.protocol == Protocol::Dccp)
        }
        "vtag" | "stream" | "ssn" | "ppid" | "tsn" => {
            meta.protocol == Protocol::Sctp || meta.is_native_sctp() || meta.is_l7()
        }
        "coverage" => meta.protocol == Protocol::Udplite || meta.is_l7(),
        "ccval" | "cscov" => meta.protocol == Protocol::Dccp || meta.is_l7(),
        _ => true,
    }
}

/// Suggests a protocol-scoped modifier keyword from [`crate::ast::registry`] (never suggesting
/// modifiers belonging exclusively to unrelated protocols).
fn suggest_canonical_modifier_for_protocol(
    raw: &str,
    active_meta: Option<&'static registry::ProtocolMeta>,
    include_protocols: bool,
) -> Option<&'static str> {
    let lower = raw.to_ascii_lowercase();
    if let Some(alias) = suggest_modifier_alias(&lower) {
        let valid = match active_meta {
            Some(meta) => {
                meta.has_modifier(alias)
                    || (registry::is_universal_modifier(alias)
                        && is_universal_compatible_with(meta, alias))
            }
            None => true,
        };
        if valid {
            return Some(alias);
        }
    }

    if lower.len() < 3 {
        return None;
    }

    let mut best: Option<(&'static str, usize)> = None;
    let mut consider = |cand: &'static str| {
        if cand.len().abs_diff(lower.len()) > 2 {
            return;
        }
        let dist = edit_distance(&lower, cand);
        if dist > 0 && dist <= 2 && best.is_none_or(|(_, d)| dist < d) {
            best = Some((cand, dist));
        }
    };

    if let Some(meta) = active_meta {
        for &cand in meta.modifiers {
            consider(cand);
        }
        for &cand in registry::UNIVERSAL_MODIFIERS {
            if is_universal_compatible_with(meta, cand) {
                consider(cand);
            }
        }
        if include_protocols {
            for proto in registry::ALL_PROTOCOLS {
                consider(proto.keyword);
            }
        }
    } else {
        for &cand in registry::UNIVERSAL_MODIFIERS {
            consider(cand);
        }
    }

    best.map(|(c, _)| c)
}

/// Suggests a canonical `.frasm` structural, protocol, or universal keyword from [`crate::ast::registry`].
fn suggest_canonical_keyword(raw: &str) -> Option<&'static str> {
    let lower = raw.to_ascii_lowercase();
    if let Some(alias) = suggest_modifier_alias(&lower) {
        return Some(alias);
    }
    match lower.as_str() {
        "snmp" | "snmpv2" | "snmpv2c" => return Some("snmp2"),
        "snmpv1" => return Some("snmp1"),
        "snmpv3" => return Some("snmp3"),
        "icmpv6" | "ping" => return Some("icmp"),
        "dhcpv6" | "dhcpv4" => return Some("dhcp"),
        "complie" | "compil" | "captur" | "caputre" | "run" => return Some("capture"),
        "hots" | "hsot" | "endpoint" | "node" => return Some("host"),
        "flwo" | "folw" => return Some("flow"),
        "tds" => return Some("mssql"),
        "rfb" => return Some("vnc"),
        "skinny" => return Some("sccp"),
        "knx" => return Some("knxnetip"),
        "rpcbind" => return Some("portmap"),
        _ => {}
    }

    if lower.len() < 3 {
        return None;
    }

    let mut best: Option<(&'static str, usize)> = None;
    let mut consider = |cand: &'static str| {
        if cand.len().abs_diff(lower.len()) > 2 {
            return;
        }
        let dist = edit_distance(&lower, cand);
        if dist > 0 && dist <= 2 && best.is_none_or(|(_, d)| dist < d) {
            best = Some((cand, dist));
        }
    };

    for &cand in registry::STRUCTURAL_KEYWORDS {
        consider(cand);
    }
    for proto in registry::ALL_PROTOCOLS {
        consider(proto.keyword);
    }
    for &cand in registry::UNIVERSAL_MODIFIERS {
        consider(cand);
    }

    best.map(|(c, _)| c)
}

/// Computes the Levenshtein edit distance between two ASCII strings.
fn edit_distance(a: &str, b: &str) -> usize {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    let mut prev: Vec<usize> = (0..=b_bytes.len()).collect();
    let mut curr = alloc::vec![0usize; b_bytes.len() + 1];
    for (i, &ca) in a_bytes.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_bytes.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        core::mem::swap(&mut prev, &mut curr);
    }
    prev[b_bytes.len()]
}

/// Builds a plain-English syntax error message and `(start, len)` byte span for network technicians.
fn diagnose_parse_error<'a>(
    tokens: &[(Token<'a>, core::ops::Range<usize>, &'a str)],
    err_idx: usize,
    input_str: &'a str,
) -> (String, (usize, usize)) {
    let mut brace_depth = 0usize;
    let mut enclosing = EnclosingBlock::None;
    let mut compile_count = 0usize;
    let mut repeat_brace_stack: Vec<bool> = Vec::new();
    let mut pending_repeat = false;

    let limit = err_idx.min(tokens.len());
    for i in 0..limit {
        let (t, _, slice) = &tokens[i];
        match t {
            Token::Kw("config") if brace_depth == 0 => {
                enclosing = EnclosingBlock::Config;
                pending_repeat = false;
            }
            Token::Host if brace_depth == 0 => {
                let name = tokens.get(i + 1).map_or("<host>", |n| n.2);
                enclosing = EnclosingBlock::Host {
                    name,
                    has_ip_or_mac: false,
                };
                pending_repeat = false;
            }
            Token::Flow if brace_depth == 0 => {
                enclosing = EnclosingBlock::Flow;
                pending_repeat = false;
            }
            Token::Capture if brace_depth == 0 => {
                enclosing = EnclosingBlock::Compile;
                pending_repeat = false;
            }
            Token::Copies | Token::Iterations if brace_depth >= 1 => {
                pending_repeat = true;
            }
            Token::Ip | Token::Kw("ipv4") | Token::Kw("ipv6") | Token::Mac => {
                if let EnclosingBlock::Host { name, .. } = enclosing {
                    enclosing = EnclosingBlock::Host {
                        name,
                        has_ip_or_mac: true,
                    };
                }
            }
            Token::LBrace => {
                brace_depth += 1;
                repeat_brace_stack.push(pending_repeat);
                pending_repeat = false;
            }
            Token::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                let _ = repeat_brace_stack.pop();
                pending_repeat = false;
                if brace_depth == 0 {
                    if enclosing == EnclosingBlock::Compile {
                        compile_count += 1;
                    }
                    enclosing = EnclosingBlock::None;
                }
            }
            _ => {
                let _ = slice;
            }
        }
    }

    if err_idx >= tokens.len() {
        let eof_pos = tokens.last().map_or(input_str.len(), |entry| entry.1.end);
        let message = if enclosing == EnclosingBlock::None && compile_count == 0 {
            "Syntax error: missing 'capture { ... }' block at the end of the file. Every .frasm file must include a capture block to generate packets (for example: capture { my_flow(client, server) })".to_string()
        } else {
            "Syntax error: unexpected end of file (check for a missing closing '}' or incomplete packet statement)".to_string()
        };
        return (message, (eof_pos, 0));
    }

    let (tok, span_range, raw_slice) = &tokens[err_idx];
    let raw_slice = *raw_slice;
    let span = (span_range.start, span_range.end - span_range.start);
    let lower = raw_slice.to_ascii_lowercase();

    // 0. Check invalid string literal escape sequence before generic token fallback
    if let Token::StringLit(lit) = tok {
        let inner = lit
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(lit);
        if let Err(esc_err) = ident::unescape_bytes(inner) {
            return (
                alloc::format!(
                    "Syntax error: invalid escape sequence in string literal: {esc_err}"
                ),
                span,
            );
        }
    }

    // 0b. Deeply nested `copies` / `iterations` block exceeding `MAX_REPEAT_NESTING_DEPTH`
    if matches!(*tok, Token::Copies | Token::Iterations)
        && repeat_brace_stack.iter().filter(|&&is_rep| is_rep).count() >= MAX_REPEAT_NESTING_DEPTH
    {
        return (
            "Syntax error: copies/iterations nesting depth exceeds maximum limit of 64 levels"
                .to_string(),
            span,
        );
    }

    // 0c. Forbidden `copies random` / `iterations random` or `random..*` ranges
    if *tok == Token::Kw("random")
        && err_idx >= 1
        && matches!(tokens[err_idx - 1].0, Token::Copies | Token::Iterations)
    {
        let kw = tokens[err_idx - 1].2;
        return (
            alloc::format!(
                "Syntax error: '{kw} random' is not allowed; provide a fixed non-negative integer count"
            ),
            span,
        );
    }
    if *tok == Token::Kw("random")
        && (tokens
            .get(err_idx + 1)
            .is_some_and(|t| t.0 == Token::DotDot)
            || (err_idx >= 1 && tokens[err_idx - 1].0 == Token::DotDot))
    {
        return (
            "Syntax error: 'random' cannot be used as a range bound in 'a..b'".to_string(),
            span,
        );
    }

    // 0d. Disallowed range bounds (MAC, OID, duration)
    if matches!(tok, Token::MacAddress(_))
        && (tokens
            .get(err_idx + 1)
            .is_some_and(|t| t.0 == Token::DotDot)
            || (err_idx >= 1 && tokens[err_idx - 1].0 == Token::DotDot))
    {
        return (
            "Syntax error: MAC address ranges are not supported; ranges allow only integers, ports, VLANs, and IPs".to_string(),
            span,
        );
    }
    if matches!(tok, Token::OidStr(_))
        && (tokens
            .get(err_idx + 1)
            .is_some_and(|t| t.0 == Token::DotDot)
            || (err_idx >= 1 && tokens[err_idx - 1].0 == Token::DotDot))
    {
        return (
            "Syntax error: OID ranges are not supported; ranges allow only integers, ports, VLANs, and IPs".to_string(),
            span,
        );
    }
    if matches!(tok, Token::Number(_))
        && tokens
            .get(err_idx + 1)
            .is_some_and(|t| config::is_duration_unit(t.0))
        && tokens
            .get(err_idx + 2)
            .is_some_and(|t| t.0 == Token::DotDot)
    {
        return (
            "Syntax error: duration ranges are not supported; ranges allow only integers, ports, VLANs, and IPs".to_string(),
            span,
        );
    }

    // 0e. Reserved host names (`ip`, `ipv4`, `ipv6`, `mac`, `random`)
    if err_idx >= 1
        && tokens[err_idx - 1].0 == Token::Host
        && config::is_reserved_host_name(raw_slice)
    {
        return (
            alloc::format!(
                "Syntax error: '{raw_slice}' is reserved and cannot be used as a host name"
            ),
            span,
        );
    }

    // 0f. Diagnostics inside `config { ... }`
    if enclosing == EnclosingBlock::Config {
        if raw_slice.eq_ignore_ascii_case("maxmtu") {
            return (
                alloc::format!(
                    "Syntax error: unknown config directive '{raw_slice}': replace '{raw_slice}' with 'mtu'."
                ),
                span,
            );
        }
        if raw_slice.eq_ignore_ascii_case("randomseed") {
            return (
                "Syntax error: 'randomseed' moved inside 'config { random { seed <u64> } }'"
                    .to_string(),
                span,
            );
        }
        if raw_slice.eq_ignore_ascii_case("randomip") {
            return (
                "Syntax error: 'randomip' moved inside 'config { random { ip <cidr> } }'"
                    .to_string(),
                span,
            );
        }
        if raw_slice.eq_ignore_ascii_case("randomwait") {
            return (
                "Syntax error: 'randomwait' moved inside 'config { random { wait <min>..<max> } }'"
                    .to_string(),
                span,
            );
        }
        if raw_slice.eq_ignore_ascii_case("randompayloadlength")
            || raw_slice.eq_ignore_ascii_case("randompayloadlenght")
        {
            return (
                "Syntax error: random payload bounds moved inside 'config { random { payload <min>..<max> } }'"
                    .to_string(),
                span,
            );
        }
        if matches!(
            lower.as_str(),
            "defaultwait" | "defaultttl" | "defaultsrcport" | "defaultwindow" | "defaultipid"
        ) {
            return (
                "Syntax error: defaults moved inside 'config { defaults { wait ... ttl ... srcport ... win ... ipid ... } }'"
                    .to_string(),
                span,
            );
        }
        if lower == "perhost" {
            return (
                alloc::format!(
                    "Syntax error: '{raw_slice}' is obsolete: replace '{raw_slice}' with 'host'."
                ),
                span,
            );
        }
        if lower == "perconnection" {
            return (
                alloc::format!(
                    "Syntax error: '{raw_slice}' is obsolete: replace '{raw_slice}' with 'session'."
                ),
                span,
            );
        }
        if lower == "perpacket" {
            return (
                alloc::format!(
                    "Syntax error: '{raw_slice}' is obsolete: replace '{raw_slice}' with 'packet'."
                ),
                span,
            );
        }
        if lower == "static" && err_idx >= 1 && tokens[err_idx - 1].2 == "typing" {
            return (
                alloc::format!(
                    "Syntax error: 'typing {raw_slice}' is obsolete: replace '{raw_slice}' with 'explicit'."
                ),
                span,
            );
        }
        if matches!(lower.as_str(), "use" | "std" | "import") {
            return (
                "Syntax error: built-in stdlib flows load automatically without 'use'/'std'; import local .frasm files with 'modules { ... }'"
                    .to_string(),
                span,
            );
        }
        if matches!(tok, Token::IpAddress(_))
            && tokens.get(err_idx + 1).is_some_and(|t| t.0 == Token::Slash)
            && let Some((_, _, len_slice)) = tokens.get(err_idx + 2)
            && let (Ok(addr), Ok(prefix_len)) =
                (IpAddr::from_str(raw_slice), len_slice.parse::<u8>())
            && let Some(masked) = config::mask_cidr(addr, prefix_len)
            && masked != addr
        {
            let full_end = tokens[err_idx + 2].1.end;
            let full_span = (span_range.start, full_end.saturating_sub(span_range.start));
            return (
                alloc::format!(
                    "Syntax error: CIDR '{raw_slice}/{prefix_len}' has non-zero host bits: replace '{raw_slice}/{prefix_len}' with '{masked}/{prefix_len}'"
                ),
                full_span,
            );
        }
        if err_idx >= 1
            && tokens[err_idx - 1].0 == Token::Kw("random")
            && tokens.get(err_idx - 2).is_some_and(|t| {
                matches!(t.2, "wait" | "ttl" | "srcport" | "win" | "window" | "ipid")
            })
        {
            return (
                "Syntax error: missing random granularity after default directive; expected 'host', 'session', or 'packet'".to_string(),
                span,
            );
        }
        if raw_slice == "random"
            && err_idx >= 1
            && matches!(
                tokens[err_idx - 1].2,
                "wait" | "ttl" | "srcport" | "win" | "window" | "ipid"
            )
        {
            return (
                "Syntax error: missing random granularity after default directive; expected 'host', 'session', or 'packet'".to_string(),
                span,
            );
        }
        if err_idx >= 1 && tokens[err_idx - 1].2 == "capturestart" {
            return (
                alloc::format!(
                    "Syntax error: invalid capturestart value '{raw_slice}'; expected bare Unix seconds in 0..=4294967295 or an RFC 3339 UTC string (e.g. \"2027-01-01T00:00:00Z\")"
                ),
                span,
            );
        }
        if err_idx >= 1
            && tokens[err_idx - 1].2 == "mtu"
            && let Token::Number(_) = tok
        {
            return (
                alloc::format!(
                    "Syntax error: invalid mtu value '{raw_slice}'; expected an integer in 68..=65535"
                ),
                span,
            );
        }
    }

    // 1. Duplicate capture block
    if *tok == Token::Capture && brace_depth == 0 && compile_count >= 1 {
        return (
            "Syntax error: duplicate 'capture' block. A .frasm file can only have one capture { ... } block — place all flow calls inside a single capture block".to_string(),
            span,
        );
    }

    // 2. Packet statement written outside a flow or capture block
    let next_is_arrow = tokens
        .get(err_idx + 1)
        .is_some_and(|t| matches!(t.0, Token::RightArrow | Token::LeftArrow));
    if enclosing != EnclosingBlock::Flow
        && enclosing != EnclosingBlock::Compile
        && (matches!(tok, Token::RightArrow | Token::LeftArrow) || next_is_arrow)
    {
        return (
            alloc::format!(
                "Syntax error: packet statement starting at '{}' is outside a flow block. Wrap packet lines inside 'flow my_flow(a, b) {{ ... }}' and call the flow inside 'capture {{ my_flow(host1, host2) }}'",
                raw_slice
            ),
            span,
        );
    }

    // 3. flow missing parameter list `(a, b)`
    if *tok == Token::LBrace && err_idx >= 2 && tokens[err_idx - 2].0 == Token::Flow {
        let flow_name = tokens[err_idx - 1].2;
        return (
            alloc::format!(
                "Syntax error: flow '{}' is missing its endpoint parameter list '(a, b)' before '{{'. Write: flow {}(c, s) {{ ... }}",
                flow_name,
                flow_name
            ),
            span,
        );
    }

    // 4. Inside a host block
    if let EnclosingBlock::Host {
        name,
        has_ip_or_mac,
    } = enclosing
    {
        if matches!(tok, Token::IpAddress(_))
            && tokens.get(err_idx + 1).is_some_and(|t| t.0 == Token::Slash)
            && let Some((_, _, len_slice)) = tokens.get(err_idx + 2)
            && let (Ok(addr), Ok(prefix_len)) =
                (IpAddr::from_str(raw_slice), len_slice.parse::<u8>())
            && let Some(masked) = config::mask_cidr(addr, prefix_len)
            && masked != addr
        {
            let full_end = tokens[err_idx + 2].1.end;
            let full_span = (span_range.start, full_end.saturating_sub(span_range.start));
            return (
                alloc::format!(
                    "Syntax error: CIDR '{raw_slice}/{prefix_len}' has non-zero host bits: replace '{raw_slice}/{prefix_len}' with '{masked}/{prefix_len}'"
                ),
                full_span,
            );
        }
        if *tok == Token::Slash {
            return (
                alloc::format!(
                    "Syntax error: subnet masks (CIDR notation) are only valid after 'ip|ipv4|ipv6 random <cidr>' in host '{}'",
                    name
                ),
                span,
            );
        }
        if matches!(
            *tok,
            Token::Ip | Token::Kw("ipv4") | Token::Kw("ipv6") | Token::Mac
        ) {
            let mut scan_idx = err_idx;
            let mut found_dup = false;
            while scan_idx > 0 {
                scan_idx -= 1;
                let prev = &tokens[scan_idx].0;
                if *prev == Token::LBrace {
                    break;
                }
                let both_ip = matches!(*tok, Token::Ip | Token::Kw("ipv4") | Token::Kw("ipv6"))
                    && matches!(*prev, Token::Ip | Token::Kw("ipv4") | Token::Kw("ipv6"));
                if both_ip || (*tok == Token::Mac && *prev == Token::Mac) {
                    found_dup = true;
                    break;
                }
            }
            if found_dup {
                let field_kw = if *tok == Token::Mac {
                    "mac"
                } else {
                    "ip/ipv4/ipv6"
                };
                return (
                    alloc::format!(
                        "Syntax error: duplicate '{}' declaration inside host '{}'. Each host block allows at most one '{}' field",
                        field_kw,
                        name,
                        field_kw
                    ),
                    span,
                );
            }
        }
        if *tok == Token::RBrace && !has_ip_or_mac {
            return (
                alloc::format!(
                    "Syntax error: host '{}' must specify at least an 'ip'/'ipv4'/'ipv6' or 'mac' field. Example: host {} {{ ipv4 10.0.0.1 }} or host {} {{ mac random }}",
                    name,
                    name,
                    name
                ),
                span,
            );
        }
        if matches!(lower.as_str(), "ip4" | "ip6" | "addr" | "address") {
            return (
                alloc::format!(
                    "Syntax error: unexpected '{}' in host '{}'. Use 'ip', 'ipv4', or 'ipv6' (for example: ipv4 10.0.0.1 or ipv6 2001:db8::1)",
                    raw_slice,
                    name
                ),
                span,
            );
        }
        if matches!(
            lower.as_str(),
            "mask" | "netmask" | "subnet" | "subnet_mask" | "prefix" | "cidr"
        ) {
            return (
                alloc::format!(
                    "Syntax error: unexpected '{}' in host '{}'. Subnet masks are only valid after 'random <cidr>' or inside config {{ random {{ ip <cidr> }} }}",
                    raw_slice,
                    name
                ),
                span,
            );
        }
        if err_idx >= 1 && tokens[err_idx - 1].0 == Token::Kw("ipv4") {
            return (
                alloc::format!(
                    "Syntax error: invalid IPv4 value '{}' after 'ipv4'. Expected an IPv4 address (e.g. 10.0.0.1) or 'random'",
                    raw_slice
                ),
                span,
            );
        }
        if err_idx >= 1 && tokens[err_idx - 1].0 == Token::Kw("ipv6") {
            return (
                alloc::format!(
                    "Syntax error: invalid IPv6 value '{}' after 'ipv6'. Expected an IPv6 address (e.g. 2001:db8::1) or 'random'",
                    raw_slice
                ),
                span,
            );
        }
        if err_idx >= 1 && tokens[err_idx - 1].0 == Token::Ip {
            return (
                alloc::format!(
                    "Syntax error: invalid IP address '{}' after 'ip'. Expected a valid IPv4 (e.g. 10.0.0.1) or IPv6 (e.g. 2001:db8::1) address",
                    raw_slice
                ),
                span,
            );
        }
        if err_idx >= 1 && tokens[err_idx - 1].0 == Token::Mac {
            return (
                alloc::format!(
                    "Syntax error: invalid MAC value '{}' after 'mac'. Expected a MAC address, 'random', or another host name",
                    raw_slice
                ),
                span,
            );
        }
    }

    // 5. Direct typo and v4.0.0 migration diagnostics
    if matches!(tok, Token::Ident(_)) {
        if raw_slice.eq_ignore_ascii_case("compile") {
            return (
                alloc::format!(
                    "Syntax error: unexpected '{raw_slice}': replace '{raw_slice}' with 'capture'."
                ),
                span,
            );
        }
        if raw_slice.eq_ignore_ascii_case("repeat") {
            return (
                alloc::format!(
                    "Syntax error: unexpected '{raw_slice}': replace '{raw_slice}' with 'copies'."
                ),
                span,
            );
        }
        if raw_slice.eq_ignore_ascii_case("iterate") || raw_slice.eq_ignore_ascii_case("loop") {
            return (
                alloc::format!(
                    "Syntax error: unexpected '{raw_slice}': replace '{raw_slice}' with 'iterations'."
                ),
                span,
            );
        }
        if raw_slice.eq_ignore_ascii_case("sweep")
            || raw_slice.eq_ignore_ascii_case("swoop")
            || raw_slice.eq_ignore_ascii_case("implicitsweep")
        {
            return (
                alloc::format!(
                    "Syntax error: '{raw_slice}' was removed; write 'a..b' ranges directly on frame statements or flow calls"
                ),
                span,
            );
        }
        if raw_slice.eq_ignore_ascii_case("ping4") || raw_slice.eq_ignore_ascii_case("ping6") {
            return (
                alloc::format!(
                    "Syntax error: unexpected '{raw_slice}': replace '{raw_slice}' with 'ping'."
                ),
                span,
            );
        }
        if raw_slice.eq_ignore_ascii_case("randompayloadlenght") {
            return (
                "Syntax error: random payload bounds moved inside 'config { random { payload <min>..<max> } }'"
                    .to_string(),
                span,
            );
        }
        let in_fip = tokens[..=err_idx]
            .iter()
            .rev()
            .take_while(|(t, _, _)| {
                !matches!(t, Token::RightArrow | Token::LeftArrow | Token::LBrace)
            })
            .any(|(t, _, _)| *t == Token::Kw("fip"));
        if (in_fip || !matches!(lower.as_str(), "vlan_id" | "inner_vlan_id"))
            && let Some(kw) = crate::lexer::suggest_normalized_keyword(raw_slice)
        {
            return (
                alloc::format!(
                    "Syntax error: unexpected '{}': replace '{}' with '{}'.",
                    raw_slice,
                    raw_slice,
                    kw
                ),
                span,
            );
        }
    }

    // 6. Raw IP/MAC endpoints, missing `wait` units, and missing packet protocols in flows/compile
    if matches!(enclosing, EnclosingBlock::Flow | EnclosingBlock::Compile) {
        let in_endpoint_or_arg_pos = next_is_arrow
            || (err_idx >= 1
                && matches!(
                    tokens[err_idx - 1].0,
                    Token::RightArrow | Token::LeftArrow | Token::LParen | Token::Comma
                ));
        if matches!(tok, Token::IpAddress(_)) {
            if in_endpoint_or_arg_pos && IpAddr::from_str(raw_slice).is_ok() {
                return (
                    alloc::format!(
                        "Syntax error: unexpected IP address '{}' where a host or parameter name is expected. Declare a host block first (for example: 'host h1 {{ ip {} }}') and reference 'h1' here",
                        raw_slice,
                        raw_slice
                    ),
                    span,
                );
            }
            if IpAddr::from_str(raw_slice).is_err() {
                return (
                    alloc::format!(
                        "Syntax error: invalid IP address '{}'. Expected a valid IPv4 (e.g. 10.0.0.1) or IPv6 (e.g. 2001:db8::1) address",
                        raw_slice
                    ),
                    span,
                );
            }
        }
        if matches!(tok, Token::MacAddress(_)) && in_endpoint_or_arg_pos {
            return (
                alloc::format!(
                    "Syntax error: unexpected MAC address '{}' where a host or parameter name is expected. Declare a host block first (for example: 'host h1 {{ mac {} }}') and reference 'h1' here",
                    raw_slice,
                    raw_slice
                ),
                span,
            );
        }

        // `wait <num>` missing or invalid time unit (`ns`, `us`, `ms`, `s`, `m`)
        if err_idx >= 2
            && tokens[err_idx - 2].0 == Token::Wait
            && matches!(tokens[err_idx - 1].0, Token::Number(_))
        {
            let num_tok = &tokens[err_idx - 1];
            if matches!(tok, Token::Ident(_)) {
                return (
                    alloc::format!(
                        "Syntax error: invalid time unit '{}' after 'wait {}'. Valid units are 'ns', 'us', 'ms', 's', or 'm' (for example: 'wait {}ms')",
                        raw_slice,
                        num_tok.2,
                        num_tok.2
                    ),
                    span,
                );
            }
            return (
                alloc::format!(
                    "Syntax error: missing time unit after 'wait {}'. Append 'ns', 'us', 'ms', 's', or 'm' directly after the number (for example: 'wait {}ms')",
                    num_tok.2,
                    num_tok.2
                ),
                (num_tok.1.start, num_tok.1.end - num_tok.1.start),
            );
        }
        if err_idx >= 1 && tokens[err_idx - 1].0 == Token::Wait {
            if matches!(tok, Token::Number(_)) && !raw_slice.starts_with('-') {
                return (
                    alloc::format!(
                        "Syntax error: wait duration '{}' exceeds the maximum supported timestamp range. Specify a smaller duration with 'ns', 'us', 'ms', 's', or 'm' (for example: 'wait 500ms' or 'wait 60s')",
                        raw_slice
                    ),
                    span,
                );
            }
            if !matches!(tok, Token::Number(_)) {
                return (
                    "Syntax error: expected a non-negative integer and time unit after 'wait' (for example: 'wait 5ms', 'wait 100us', or 'wait 1s')".to_string(),
                    span,
                );
            }
        }

        // Packet statement missing an explicit protocol keyword (`c -> s`, `c -> s payload "hi"`, etc.)
        if next_is_arrow
            && !matches!(
                tok,
                Token::IpAddress(_)
                    | Token::MacAddress(_)
                    | Token::Number(_)
                    | Token::StringLit(_)
                    | Token::OidStr(_)
            )
            && let (Some(arrow_tok), Some(callee_tok)) =
                (tokens.get(err_idx + 1), tokens.get(err_idx + 2))
        {
            let head_span = (
                span_range.start,
                callee_tok.1.end.saturating_sub(span_range.start),
            );
            return (
                alloc::format!(
                    "Syntax error: packet statement '{} {} {}' is missing a protocol keyword. Specify a protocol after the endpoints (for example: '{} {} {} tcp syn', '{} {} {} udp dstport 53', or '{} {} {} icmp echorequest')",
                    raw_slice,
                    arrow_tok.2,
                    callee_tok.2,
                    raw_slice,
                    arrow_tok.2,
                    callee_tok.2,
                    raw_slice,
                    arrow_tok.2,
                    callee_tok.2,
                    raw_slice,
                    arrow_tok.2,
                    callee_tok.2
                ),
                head_span,
            );
        }
    }

    // 7. Common networking aliases and muscle-memory mistakes
    if matches!(lower.as_str(), "port" | "ports") {
        return (
            alloc::format!(
                "Syntax error: unexpected token '{}'. FrameAssembly uses 'dstport <port>' for destination port and 'srcport <port>' for source port (for example: dstport 80)",
                raw_slice
            ),
            span,
        );
    }
    if matches!(lower.as_str(), "sport" | "source_port" | "sourceport") {
        return (
            alloc::format!(
                "Syntax error: unexpected token '{}'. Did you mean 'srcport'? (replace '{}' with 'srcport')",
                raw_slice,
                raw_slice
            ),
            span,
        );
    }
    if matches!(
        lower.as_str(),
        "dport" | "dest_port" | "destport" | "destination_port"
    ) {
        return (
            alloc::format!(
                "Syntax error: unexpected token '{}'. Did you mean 'dstport'? (replace '{}' with 'dstport')",
                raw_slice,
                raw_slice
            ),
            span,
        );
    }
    if matches!(tok, Token::Number(_)) && err_idx >= 1 && tokens[err_idx - 1].0 == Token::Kw("ack")
    {
        return (
            alloc::format!(
                "Syntax error: unexpected number '{}' after 'ack'. In .frasm, 'ack' alone is a TCP flag; did you mean 'acknum {}' to set the acknowledgment number?",
                raw_slice,
                raw_slice
            ),
            span,
        );
    }
    if matches!(
        lower.as_str(),
        "ackno" | "ack_number" | "acknumber" | "acknowledgment"
    ) {
        return (
            alloc::format!(
                "Syntax error: unexpected token '{}'. Did you mean 'acknum <number>'? (replace '{}' with 'acknum')",
                raw_slice,
                raw_slice
            ),
            span,
        );
    }
    if matches!(lower.as_str(), "hoplimit" | "hop_limit" | "hlim") {
        return (
            alloc::format!(
                "Syntax error: unexpected token '{}'. FrameAssembly uses 'ttl' for both IPv4 Time-to-Live and IPv6 Hop Limit (replace '{}' with 'ttl')",
                raw_slice,
                raw_slice
            ),
            span,
        );
    }
    if matches!(lower.as_str(), "tds" | "rfb" | "skinny" | "knx") {
        let replacement = match lower.as_str() {
            "tds" => "mssql",
            "rfb" => "vnc",
            "skinny" => "sccp",
            _ => "knxnetip",
        };
        return (
            alloc::format!(
                "Syntax error: unexpected protocol alias '{}': replace '{}' with '{}'",
                raw_slice,
                raw_slice,
                replacement
            ),
            span,
        );
    }
    if matches!(
        lower.as_str(),
        "tos" | "traffic_class" | "trafficclass" | "tclass"
    ) {
        return (
            alloc::format!(
                "Syntax error: unexpected token '{}'. Did you mean 'dscp <0..63>' (or 'ecn <0..3>')?",
                raw_slice
            ),
            span,
        );
    }
    if matches!(lower.as_str(), "cos" | "dot1p") {
        return (
            alloc::format!(
                "Syntax error: unexpected token '{}'. Did you mean 'pcp <0..7>' (with 'vlan <id>') for 802.1p Class of Service?",
                raw_slice
            ),
            span,
        );
    }
    if matches!(
        lower.as_str(),
        "vlan_id" | "vlanid" | "vid" | "svlan" | "cvlan" | "outer_vlan" | "outervlan"
    ) {
        return (
            alloc::format!(
                "Syntax error: unexpected token '{}'. Did you mean 'vlan <id>' or 'qinq <outer> innervlan <inner>'?",
                raw_slice
            ),
            span,
        );
    }
    if matches!(tok, Token::Number(_)) && err_idx >= 2 && tokens[err_idx - 2].0 == Token::Kw("qinq")
    {
        return (
            alloc::format!(
                "Syntax error: missing 'innervlan' keyword before inner VLAN ID '{}'. Write: qinq {} innervlan {}",
                raw_slice,
                tokens[err_idx - 1].2,
                raw_slice
            ),
            span,
        );
    }
    if *tok == Token::Host && matches!(enclosing, EnclosingBlock::Flow | EnclosingBlock::Compile) {
        return (
            "Syntax error: unexpected 'host' inside a flow packet statement. Did you mean 'hosthdr \"<hostname>\"' for the HTTP Host header?".to_string(),
            span,
        );
    }
    if *tok == Token::Wait && matches!(enclosing, EnclosingBlock::Flow | EnclosingBlock::Compile) {
        return (
            "Syntax error: invalid 'wait' statement (expected 'wait <u64><ns|us|ms|s|m|h|d>' or 'wait random')".to_string(),
            span,
        );
    }
    if matches!(
        tok,
        Token::StringLit(_) | Token::Ident(_) | Token::Number(_) | Token::OidStr(_)
    ) && err_idx >= 1
    {
        let prev_tok = &tokens[err_idx - 1].0;
        if matches!(prev_tok, Token::Kw("dcid") | Token::Kw("scid")) {
            return (
                alloc::format!(
                    "Syntax error: invalid QUIC connection ID '{}' (expected even-length hex up to 20 bytes)",
                    raw_slice
                ),
                span,
            );
        }
        if *prev_tok == Token::Kw("area") {
            return (
                alloc::format!(
                    "Syntax error: invalid S7comm area '{}' (expected numeric 0..=255 or PE, I, PA, Q, MK, M, DB, CT, C, TM, T)",
                    raw_slice
                ),
                span,
            );
        }
        if *prev_tok == Token::Kw("command") {
            return (
                alloc::format!(
                    "Syntax error: invalid command '{}' (expected request/1 or response/2 for RIP)",
                    raw_slice
                ),
                span,
            );
        }
        if *prev_tok == Token::Kw("real") {
            return (
                alloc::format!(
                    "Syntax error: invalid BACnet real '{}' (expected a finite floating-point number)",
                    raw_slice
                ),
                span,
            );
        }
    }
    if let Token::Number(num_str) = tok {
        let prev_kw = if err_idx >= 1 {
            tokens[err_idx - 1].2
        } else {
            "field"
        };
        if err_idx >= 1 {
            let prev_tok = &tokens[err_idx - 1].0;
            if *prev_tok == Token::Kw("precision") {
                return (
                    alloc::format!("NTP precision {raw_slice} out of range (-128..=127)"),
                    span,
                );
            }
            if *prev_tok == Token::Kw("acks") {
                return (
                    alloc::format!("{prev_kw} {raw_slice} out of range (-32768..=32767)"),
                    span,
                );
            }
            if *prev_tok == Token::Kw("errcode") {
                let in_kafka = tokens[..err_idx]
                    .iter()
                    .rev()
                    .take_while(|(t, _, _)| {
                        !matches!(t, Token::RightArrow | Token::LeftArrow | Token::LBrace)
                    })
                    .any(|(t, _, _)| *t == Token::Kw("kafka"));
                if in_kafka {
                    return (
                        alloc::format!("{prev_kw} {raw_slice} out of range (-32768..=32767)"),
                        span,
                    );
                }
            }
            if matches!(
                prev_tok,
                Token::Kw("etype")
                    | Token::Kw("msgid")
                    | Token::Kw("correlationid")
                    | Token::Kw("partition")
            ) && num_str.starts_with('-')
            {
                return (
                    alloc::format!("{prev_kw} {raw_slice} out of range (-2147483648..=2147483647)"),
                    span,
                );
            }
        }
        if num_str.starts_with('-') {
            return (
                alloc::format!(
                    "Syntax error: invalid negative number '{}' after '{}'. Expected a non-negative integer",
                    raw_slice,
                    prev_kw
                ),
                span,
            );
        }
        if err_idx >= 1 {
            let prev_tok = &tokens[err_idx - 1].0;
            let range_msg = match prev_tok {
                Token::Kw("srcport") | Token::Kw("dstport") => {
                    Some(alloc::format!("port {raw_slice} out of range (0..=65535)"))
                }
                Token::Kw("vlan") => Some(alloc::format!(
                    "VLAN ID {raw_slice} out of range (0..=4095)"
                )),
                Token::Kw("qinq") => Some(alloc::format!(
                    "QinQ VLAN ID {raw_slice} out of range (0..=4095)"
                )),
                Token::Kw("innervlan") => Some(alloc::format!(
                    "QinQ innervlan ID {raw_slice} out of range (0..=4095)"
                )),
                Token::Kw("pcp") => Some(alloc::format!("PCP {raw_slice} out of range (0..=7)")),
                Token::Kw("dei") => Some(alloc::format!("DEI {raw_slice} out of range (0..=1)")),
                Token::Kw("exp" | "tc") => {
                    Some(alloc::format!("MPLS exp {raw_slice} out of range (0..=7)"))
                }
                Token::Kw("bos") => {
                    Some(alloc::format!("MPLS bos {raw_slice} out of range (0..=1)"))
                }
                Token::Kw("dscp") => Some(alloc::format!("DSCP {raw_slice} out of range (0..=63)")),
                Token::Kw("ecn") => Some(alloc::format!("ECN {raw_slice} out of range (0..=3)")),
                Token::Kw("ttl") => Some(alloc::format!("TTL {raw_slice} out of range (0..=255)")),
                Token::Kw("flags") => {
                    let is_u32_flags = tokens[..err_idx]
                        .iter()
                        .rev()
                        .take_while(|(t, _, _)| {
                            !matches!(t, Token::RightArrow | Token::LeftArrow | Token::LBrace)
                        })
                        .any(|(t, _, _)| {
                            matches!(
                                t,
                                Token::Kw("memcached") | Token::Kw("mongodb") | Token::Kw("ntlm")
                            )
                        });
                    let is_u16_flags = tokens[..err_idx]
                        .iter()
                        .rev()
                        .take_while(|(t, _, _)| {
                            !matches!(t, Token::RightArrow | Token::LeftArrow | Token::LBrace)
                        })
                        .any(|(t, _, _)| {
                            matches!(
                                t,
                                Token::Kw("dns")
                                    | Token::Kw("mdns")
                                    | Token::Kw("doh")
                                    | Token::Kw("llmnr")
                                    | Token::Kw("nbns")
                                    | Token::Kw("l2tp")
                                    | Token::Kw("tns")
                                    | Token::Kw("efmoam")
                            )
                        });
                    let max_bound = if is_u32_flags {
                        "4294967295"
                    } else if is_u16_flags {
                        "65535"
                    } else {
                        "255"
                    };
                    Some(alloc::format!(
                        "{prev_kw} {raw_slice} out of range (0..={max_bound})"
                    ))
                }
                Token::Kw("mplsttl")
                | Token::Kw("wscale")
                | Token::Kw("nextheader")
                | Token::Kw("nextpayload")
                | Token::Kw("maxresp")
                | Token::Kw("opttype")
                | Token::Kw("diag")
                | Token::Kw("mult")
                | Token::Kw("tableid")
                | Token::Kw("vrid")
                | Token::Kw("state")
                | Token::Kw("actorstate")
                | Token::Kw("partnerstate")
                | Token::Kw("version")
                | Token::Kw("eapcode")
                | Token::Kw("eapid")
                | Token::Kw("eapmethod")
                | Token::Kw("group")
                | Token::Kw("type") => Some(alloc::format!(
                    "{prev_kw} {raw_slice} out of range (0..=255)"
                )),
                Token::Kw("win")
                | Token::Kw("window")
                | Token::Kw("urgent")
                | Token::Kw("mss")
                | Token::Kw("ipid")
                | Token::Kw("fragoffset")
                | Token::Kw("ethertype")
                | Token::Kw("stream")
                | Token::Kw("ssn")
                | Token::Kw("maxage")
                | Token::Kw("hellotime")
                | Token::Kw("forwarddelay")
                | Token::Kw("actorkey")
                | Token::Kw("actorport")
                | Token::Kw("partnerkey")
                | Token::Kw("partnerport")
                | Token::Kw("routerlifetime")
                | Token::Kw("maxrespdelay")
                | Token::Kw("optclass")
                | Token::Kw("protocoltype")
                | Token::Kw("hellointerval")
                | Token::Kw("holdtime")
                | Token::Kw("advint")
                | Token::Kw("priority")
                | Token::Kw("id")
                | Token::Kw("greproto")
                | Token::Kw("udpsize")
                | Token::Kw("tag") => Some(alloc::format!(
                    "{prev_kw} {raw_slice} out of range (0..=65535)"
                )),
                Token::Ident(_)
                | Token::RightArrow
                | Token::LeftArrow
                | Token::LBrace
                | Token::RBrace
                | Token::LParen
                | Token::RParen
                | Token::Comma
                | Token::StringLit(_)
                | Token::IpAddress(_)
                | Token::MacAddress(_)
                | Token::OidStr(_)
                | Token::Number(_) => None,
                Token::Copies | Token::Iterations => {
                    let parsed_u64 = if let Some(h) = num_str
                        .strip_prefix("0x")
                        .or_else(|| num_str.strip_prefix("0X"))
                    {
                        u64::from_str_radix(h, 16).ok()
                    } else {
                        num_str.parse::<u64>().ok()
                    };
                    if parsed_u64.is_none() {
                        Some(alloc::format!(
                            "{} count {raw_slice} out of range (0..={})",
                            prev_kw,
                            u64::MAX
                        ))
                    } else {
                        None
                    }
                }
                _ => {
                    let parsed_u64 = if let Some(h) = num_str
                        .strip_prefix("0x")
                        .or_else(|| num_str.strip_prefix("0X"))
                    {
                        u64::from_str_radix(h, 16).ok()
                    } else {
                        num_str.parse::<u64>().ok()
                    };
                    if parsed_u64.is_none() || parsed_u64 > Some(u64::from(u32::MAX)) {
                        Some(alloc::format!(
                            "{prev_kw} {raw_slice} out of range (exceeds maximum integer value)"
                        ))
                    } else {
                        None
                    }
                }
            };
            if let Some(msg) = range_msg {
                return (msg, span);
            }
        }
    }

    // Fail-closed active protocol check BEFORE generic keyword fuzzy suggestions so inside an active
    // protocol statement (e.g. `ospf hello area`), unrelated protocol keywords like `arp` are never suggested.
    if matches!(enclosing, EnclosingBlock::Flow | EnclosingBlock::Compile)
        && !matches!(
            tok,
            Token::RightArrow
                | Token::LeftArrow
                | Token::LBrace
                | Token::RBrace
                | Token::LParen
                | Token::RParen
                | Token::Copies
                | Token::Iterations
        )
    {
        let mut active_proto: Option<&str> = None;
        let mut fallback_l2_tag: Option<&str> = None;
        let mut scan_idx = err_idx;
        while scan_idx > 0 {
            scan_idx -= 1;
            let (prev_token, _prev_span, prev_slice) = &tokens[scan_idx];
            if matches!(
                prev_token,
                Token::RightArrow
                    | Token::LeftArrow
                    | Token::LBrace
                    | Token::RBrace
                    | Token::RParen
            ) {
                break;
            }
            if matches!(
                prev_token,
                Token::Kw("vlan") | Token::Kw("qinq") | Token::Kw("mpls")
            ) {
                fallback_l2_tag.get_or_insert(*prev_slice);
            }
            let probe = &tokens[scan_idx..=scan_idx];
            let mut probe_stream: Stream<'_, 'a> = probe;
            if fields::parse_protocol_keyword(&mut probe_stream).is_ok() {
                active_proto = Some(*prev_slice);
            }
        }
        let from_l2_wrapper = active_proto.is_none() && fallback_l2_tag.is_some();
        if let Some(proto_kw) = active_proto.or(fallback_l2_tag) {
            if proto_kw.eq_ignore_ascii_case("coap")
                && *tok == Token::Kw("token")
                && tokens.get(err_idx + 1).is_some_and(|(t, _, _)| {
                    matches!(t, Token::StringLit(_) | Token::Number(_) | Token::Ident(_))
                })
            {
                return (
                    "Syntax error: invalid CoAP token (expected 0..=8 bytes ASCII or valid hex literal)".to_string(),
                    span,
                );
            }
            if proto_kw.eq_ignore_ascii_case("rip") && *tok == Token::Kw("command") {
                return (
                    "Syntax error: invalid RIP command (expected request/1 or response/2)"
                        .to_string(),
                    span,
                );
            }
            if proto_kw.eq_ignore_ascii_case("ospf") && lower == "area" {
                return (
                    alloc::format!(
                        "Syntax error: unexpected modifier '{}' for protocol 'ospf' (replace '{}' with 'areaid')",
                        raw_slice,
                        raw_slice
                    ),
                    span,
                );
            }
            let active_meta = registry::protocol_by_keyword(proto_kw);
            if let Some(suggestion) =
                suggest_canonical_modifier_for_protocol(raw_slice, active_meta, from_l2_wrapper)
            {
                return (
                    alloc::format!(
                        "Syntax error: unexpected modifier '{}' for protocol '{}' (protocol '{}' does not accept '{}'). Did you mean '{}'? (replace '{}' with '{}')",
                        raw_slice,
                        proto_kw,
                        proto_kw,
                        raw_slice,
                        suggestion,
                        raw_slice,
                        suggestion
                    ),
                    span,
                );
            }
            let owners = registry::protocols_accepting_modifier(&lower, 4);
            if !owners.is_empty() {
                let owner_list = owners.join("', '");
                return (
                    alloc::format!(
                        "Syntax error: unexpected modifier '{}' for protocol '{}' (protocol '{}' does not accept '{}'; '{}' belongs to '{}')",
                        raw_slice,
                        proto_kw,
                        proto_kw,
                        raw_slice,
                        raw_slice,
                        owner_list
                    ),
                    span,
                );
            }
            return (
                alloc::format!(
                    "Syntax error: unexpected modifier '{}' for protocol '{}' (protocol '{}' does not accept '{}')",
                    raw_slice,
                    proto_kw,
                    proto_kw,
                    raw_slice
                ),
                span,
            );
        }
    }

    if let Some(suggestion) = suggest_canonical_keyword(raw_slice) {
        return (
            alloc::format!(
                "Syntax error: unexpected token '{}', expected a valid statement or protocol modifier. Did you mean '{}'? (replace '{}' with '{}')",
                raw_slice,
                suggestion,
                raw_slice,
                suggestion
            ),
            span,
        );
    }

    // Bare flow call inside `compile { my_flow }` missing `(host1, host2)` arguments
    if enclosing == EnclosingBlock::Compile {
        if matches!(tok, Token::Ident(_))
            && err_idx >= 1
            && matches!(tokens[err_idx - 1].0, Token::LBrace | Token::RParen)
            && !next_is_arrow
            && tokens.get(err_idx + 1).is_none_or(|t| t.0 != Token::LParen)
        {
            return (
                alloc::format!(
                    "Syntax error: flow call '{}' inside compile is missing its host arguments in parentheses — for example: {}(client, server)",
                    raw_slice,
                    raw_slice
                ),
                span,
            );
        }
        if *tok == Token::RBrace
            && err_idx >= 2
            && matches!(tokens[err_idx - 1].0, Token::Ident(_))
            && matches!(tokens[err_idx - 2].0, Token::LBrace | Token::RParen)
        {
            let prev = &tokens[err_idx - 1];
            return (
                alloc::format!(
                    "Syntax error: flow call '{}' inside compile is missing its host arguments in parentheses — for example: {}(client, server)",
                    prev.2,
                    prev.2
                ),
                (prev.1.start, prev.1.end - prev.1.start),
            );
        }
    }

    (
        alloc::format!(
            "Syntax error: unexpected token '{}', expected a valid statement or protocol modifier",
            raw_slice
        ),
        span,
    )
}

/// Rejects any user-declared `flow` whose name collides with [`RESERVED_STDLIB_FLOWS`].
fn check_reserved_stdlib_flows(program: &Program<'_>, src: &str) -> Result<(), CompilerError> {
    for flow in &program.flows {
        if config::is_reserved_stdlib_flow(flow.name) {
            return Err(CompilerError::SemanticError {
                message: alloc::format!(
                    "Cannot redefine reserved standard-library flow '{}'",
                    flow.name
                ),
                src: src.to_string(),
                span: flow.span,
            });
        }
    }
    Ok(())
}

/// Checks file-local `typing explicit` requirements on all flows declared in this file.
fn check_typing_explicit(program: &Program<'_>, src: &str) -> Result<(), CompilerError> {
    if program.config.typing_explicit != Some(true) {
        return Ok(());
    }
    for flow in &program.flows {
        for param in &flow.typed_params {
            if param.ty.is_none() {
                return Err(CompilerError::SemanticError {
                    message: alloc::format!(
                        "Flow '{}' parameter '{}' requires an explicit type under 'typing explicit'",
                        flow.name,
                        param.name
                    ),
                    src: src.to_string(),
                    span: param.span,
                });
            }
        }
    }
    Ok(())
}

/// Internal parser helper used by `linker.rs` for embedded stdlib `.frasm` modules (skips the
/// reserved-stdlib-flow name check while preserving full syntax diagnostics).
pub(crate) fn parse_raw_module<'a>(input_str: &'a str) -> Result<Program<'a>, CompilerError> {
    let tokens = crate::lexer::lex_with_slices(input_str)?;
    let mut stream: Stream<'_, 'a> = &tokens;

    match parse_all_with_mode(&mut stream, input_str, true) {
        Ok(program) if stream.is_empty() => Ok(program),
        _ => {
            let err_idx = tokens.len() - stream.len();
            let (message, span) = diagnose_parse_error(&tokens, err_idx, input_str);
            Err(CompilerError::ParseError {
                message,
                src: input_str.to_string(),
                span,
            })
        }
    }
}

/// Parses a single `.frasm` entry or standalone library file (`0` `capture { ... }` blocks allowed).
///
/// Sets [`Program::is_library`] to `true` when `capture { ... }` is omitted, enforces
/// [`RESERVED_STDLIB_FLOWS`] and file-local `typing explicit`, and runs full semantic validation
/// immediately for standalone single-file entry programs without `modules { ... }` or prelude calls.
///
/// # Errors
/// Returns [`CompilerError`] on lexical, syntax, reserved-name, typing, or semantic failures.
pub fn parse_module_file<'a>(
    input_str: &'a str,
    limits: CompileLimits,
) -> Result<Program<'a>, CompilerError> {
    let mut program = parse_raw_module(input_str)?;
    check_reserved_stdlib_flows(&program, input_str)?;
    check_typing_explicit(&program, input_str)?;

    if !program.is_library
        && program.config.modules.is_empty()
        && !validation::program_calls_reserved_stdlib_flow(&program)
    {
        validate_semantics_with_limits(&mut program, input_str, limits)?;
    } else {
        validation::validate_module_local(&mut program, input_str)?;
    }

    Ok(program)
}

/// Parses a complete FrameAssembly entry program using explicit [`CompileLimits`].
///
/// # Errors
/// Returns [`CompilerError`] on lexical, syntax, reserved-name, typing, or semantic failures.
pub fn parse_program_with_limits<'a>(
    input_str: &'a str,
    limits: CompileLimits,
) -> Result<Program<'a>, CompilerError> {
    let tokens = crate::lexer::lex_with_slices(input_str)?;
    let mut stream: Stream<'_, 'a> = &tokens;

    let mut program = match parse_all_with_mode(&mut stream, input_str, false) {
        Ok(program) if stream.is_empty() => program,
        _ => {
            let err_idx = tokens.len() - stream.len();
            let (message, span) = diagnose_parse_error(&tokens, err_idx, input_str);
            return Err(CompilerError::ParseError {
                message,
                src: input_str.to_string(),
                span,
            });
        }
    };

    check_reserved_stdlib_flows(&program, input_str)?;
    check_typing_explicit(&program, input_str)?;
    validate_semantics_with_limits(&mut program, input_str, limits)?;

    Ok(program)
}

/// Parses a complete FrameAssembly program using [`CompileLimits::WASM`] safety ceilings.
///
/// # Examples
/// ```
/// use frameassembly::parser::parse_program;
///
/// let input = "host client { ip 10.0.0.1 }\ncapture {}";
/// let program = parse_program(input).unwrap();
/// assert_eq!(program.hosts.len(), 1);
/// ```
///
/// # Errors
/// Returns [`CompilerError::ParseError`] or [`CompilerError::SemanticError`] if:
/// * The input contains syntax errors.
/// * The tokens do not match the expected grammar.
/// * There are unexpected trailing tokens after the program block.
/// * Semantic rules (ranges, mixed IP versions, duplicate declarations) are violated.
pub fn parse_program<'a>(input_str: &'a str) -> Result<Program<'a>, CompilerError> {
    parse_program_with_limits(input_str, CompileLimits::WASM)
}
