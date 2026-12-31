//! Declarative table-driven modifier parser engine for FrameAssembly protocols.
//!
//! Replaces ~950 repetitive per-protocol combinator files with compact static [`FieldSpec`] tables
//! interpreted by a single non-generic [`parse_schema_field`] function. Preserves exact
//! `ErrMode::Cut` cursor rewind discipline on range, IP-family, length, and enum validation errors
//! while producing typed [`FieldVal`] entries inside [`ParsedField::Field`].

use core::str::FromStr;

use winnow::ModalResult as PResult;
use winnow::combinator::cut_err;
use winnow::error::{ContextError, ErrMode};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::ast::field_bag::FieldVal;
use crate::lexer::Token;

use super::{
    ParsedField, Stream, parse_hex_bytes, parse_i64, parse_ip, parse_mac, parse_raw_string_lit,
    parse_str_val, parse_u64,
};

/// Argument shape and validation rule for a single protocol-scoped modifier keyword.
#[allow(
    dead_code,
    reason = "Oid and Enum variants are reserved for declarative schema migration"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldKind {
    /// Bare boolean flag modifier (consumes no argument).
    Flag,
    /// Optional boolean argument (`1`/`true` or `0`/`false`, defaults to `true`).
    Bool,
    /// Unsigned 8-bit integer (`0..=255`).
    U8,
    /// Unsigned 16-bit integer (`0..=65535`).
    U16,
    /// Unsigned 32-bit integer (`0..=4294967295`).
    U32,
    /// Unsigned 64-bit integer.
    U64,
    /// Unsigned 16-bit integer constrained to the inclusive range `(min, max)`.
    RangeU16(u16, u16),
    /// Signed 8-bit integer (`-128..=127`).
    I8,
    /// Signed 16-bit integer (`-32768..=32767`).
    I16,
    /// Signed 32-bit integer (`-2147483648..=2147483647`).
    I32,
    /// Signed 64-bit integer.
    I64,
    /// Finite IEEE 754 `f32` value encoded as its raw `u32` bit pattern inside [`FieldVal::U64`].
    F32Bits,
    /// Quoted string or bare identifier slice.
    Str,
    /// Hex string or integer byte payload.
    Hex,
    /// Hex byte payload constrained to an exact octet length.
    HexLen(usize),
    /// IPv4 or IPv6 address literal.
    Ip,
    /// IPv4-only address literal.
    Ipv4,
    /// IPv6-only address literal.
    Ipv6,
    /// IEEE 802.3 6-byte MAC address literal.
    Mac,
    /// Dotted ASN.1 OID or quoted OID string.
    Oid,
    /// Closed set of allowed lowercase keyword or identifier strings.
    Enum(&'static [&'static str]),
}

/// Static declarative descriptor for a single protocol-scoped modifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FieldSpec {
    /// Strict-lowercase `[a-z0-9]+` modifier keyword.
    pub name: &'static str,
    /// Expected value syntax and validation bounds.
    pub kind: FieldKind,
}

/// Parses a finite single-precision IEEE 754 float into its raw `u32` bit pattern.
pub(crate) fn parse_f32_bits<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<(u32, usize)> {
    let bt = || ErrMode::Backtrack(ContextError::new());
    let Some((tok, span, _)) = input.first().cloned() else {
        return Err(bt());
    };
    match tok {
        Token::StringLit(_) => {
            let saved = *input;
            let raw = parse_raw_string_lit(input).map_err(|_| bt())?;
            let val = f32::from_str(raw.trim()).ok().filter(|v| v.is_finite());
            match val {
                Some(f) => Ok((f.to_bits(), span.end)),
                None => {
                    *input = saved;
                    Err(bt())
                }
            }
        }
        Token::Number(n) => {
            if let Some((Token::OidStr(frac), frac_sp, _)) = input.get(1)
                && span.end == frac_sp.start
                && frac.starts_with('.')
                && frac.len() > 1
                && frac[1..].bytes().all(|b| b.is_ascii_digit())
            {
                let combined = alloc::format!("{n}{frac}");
                if let Ok(f) = f32::from_str(&combined)
                    && f.is_finite()
                {
                    let end = frac_sp.end;
                    *input = &input[2..];
                    return Ok((f.to_bits(), end));
                }
            }
            let f = f32::from_str(n)
                .ok()
                .filter(|v| v.is_finite())
                .ok_or_else(bt)?;
            *input = &input[1..];
            Ok((f.to_bits(), span.end))
        }
        Token::OidStr(s) => {
            let f = f32::from_str(s)
                .ok()
                .filter(|v| v.is_finite())
                .ok_or_else(bt)?;
            *input = &input[1..];
            Ok((f.to_bits(), span.end))
        }
        _ => Err(bt()),
    }
}

/// Parses a protocol declaration keyword or any modifier defined in `fields`.
///
/// Matches the leading token against `proto_kw` and `fields` using a single non-generic loop.
/// On argument validation failure (integer range, IP family, byte length, or enum mismatch),
/// rewinds `*input` to the modifier keyword before returning `ErrMode::Cut`.
pub(crate) fn parse_schema_field<'i, 'a>(
    proto: Protocol,
    proto_kw: &'static str,
    fields: &'static [FieldSpec],
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    let bt = || ErrMode::Backtrack(ContextError::new());
    let Some((tok, span, slice)) = input.first().cloned() else {
        return Err(bt());
    };
    if !tok.is_keyword() {
        return Err(bt());
    }
    if slice == proto_kw {
        *input = &input[1..];
        return Ok(ParsedField::Protocol(
            proto,
            (span.start, span.end - span.start),
        ));
    }
    let Some(spec) = fields.iter().find(|entry| entry.name == slice) else {
        return Err(bt());
    };

    let saved = *input;
    let kw_span = (span.start, span.end - span.start);
    *input = &input[1..];

    let val = match spec.kind {
        FieldKind::Flag => FieldVal::Flag,
        FieldKind::Bool => {
            let bval = match input.first() {
                Some((Token::Number("1"), _, _)) | Some((Token::Ident("true"), _, _)) => {
                    *input = &input[1..];
                    true
                }
                Some((Token::Number("0"), _, _)) | Some((Token::Ident("false"), _, _)) => {
                    *input = &input[1..];
                    false
                }
                _ => true,
            };
            FieldVal::Bool(bval)
        }
        FieldKind::U8
        | FieldKind::U16
        | FieldKind::U32
        | FieldKind::U64
        | FieldKind::RangeU16(..) => {
            let num = cut_err(parse_u64).parse_next(input)?;
            let valid = match spec.kind {
                FieldKind::U8 => num <= u64::from(u8::MAX),
                FieldKind::U16 => num <= u64::from(u16::MAX),
                FieldKind::U32 => num <= u64::from(u32::MAX),
                FieldKind::RangeU16(lo, hi) => {
                    u16::try_from(num).is_ok_and(|value| (lo..=hi).contains(&value))
                }
                _ => true,
            };
            if !valid {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            }
            FieldVal::U64(num)
        }
        FieldKind::I8 | FieldKind::I16 | FieldKind::I32 | FieldKind::I64 => {
            let num = cut_err(parse_i64).parse_next(input)?;
            let valid = match spec.kind {
                FieldKind::I8 => i8::try_from(num).is_ok(),
                FieldKind::I16 => i16::try_from(num).is_ok(),
                FieldKind::I32 => i32::try_from(num).is_ok(),
                _ => true,
            };
            if !valid {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            }
            FieldVal::I64(num)
        }
        FieldKind::F32Bits => {
            let (bits, _) = cut_err(parse_f32_bits).parse_next(input)?;
            FieldVal::U64(u64::from(bits))
        }
        FieldKind::Str => {
            let text = cut_err(parse_str_val).parse_next(input)?;
            FieldVal::Str(text)
        }
        FieldKind::Hex => {
            let bytes = cut_err(parse_hex_bytes).parse_next(input)?;
            FieldVal::Bytes(bytes)
        }
        FieldKind::HexLen(expected_len) => {
            let bytes = cut_err(parse_hex_bytes).parse_next(input)?;
            if bytes.len() != expected_len {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            }
            FieldVal::Bytes(bytes)
        }
        FieldKind::Ip => {
            let ip = cut_err(parse_ip).parse_next(input)?;
            FieldVal::Ip(ip)
        }
        FieldKind::Ipv4 => {
            let ip = cut_err(parse_ip).parse_next(input)?;
            if !ip.is_ipv4() {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            }
            FieldVal::Ip(ip)
        }
        FieldKind::Ipv6 => {
            let ip = cut_err(parse_ip).parse_next(input)?;
            if !ip.is_ipv6() {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            }
            FieldVal::Ip(ip)
        }
        FieldKind::Mac => {
            let mac = cut_err(parse_mac).parse_next(input)?;
            FieldVal::Mac(mac)
        }
        FieldKind::Oid => {
            let Some((arg_tok, _, _)) = input.first().cloned() else {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            };
            let oid = match arg_tok {
                Token::StringLit(_) => cut_err(parse_raw_string_lit).parse_next(input)?,
                Token::OidStr(s) => {
                    *input = &input[1..];
                    s
                }
                Token::IpAddress(s) if !s.contains(':') => {
                    *input = &input[1..];
                    s
                }
                _ => {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
            };
            FieldVal::Str(oid)
        }
        FieldKind::Enum(allowed) => {
            let Some((arg_tok, _, arg_slice)) = input.first().cloned() else {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            };
            if (arg_tok.is_keyword() || matches!(arg_tok, Token::Ident(_)))
                && allowed.contains(&arg_slice)
            {
                *input = &input[1..];
                FieldVal::Str(arg_slice)
            } else {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            }
        }
    };

    Ok(ParsedField::Field(proto, spec.name, val, kw_span))
}

/// Dispatches an active schema-backed [`Protocol`] to its OSI-layer field dispatcher.
pub(crate) fn dispatch_schema_field<'i, 'a>(
    proto: &Protocol,
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    match crate::ast::registry::protocol_meta(*proto).layer {
        crate::ast::registry::OsiLayer::L2 => {
            super::l2::dispatch::dispatch_l2_schema_field(proto, input)
        }
        crate::ast::registry::OsiLayer::L3 => {
            super::l3::dispatch::dispatch_l3_schema_field(proto, input)
        }
        crate::ast::registry::OsiLayer::L7 => {
            super::l7::dispatch::dispatch_l7_schema_field(proto, input)
        }
        crate::ast::registry::OsiLayer::L4 => match proto {
            Protocol::Cltp => super::l3::dispatch::dispatch_l3_schema_field(proto, input),
            Protocol::Ipxspx | Protocol::Xnsspp => {
                super::l2::dispatch::dispatch_l2_schema_field(proto, input)
            }
            _ => Err(ErrMode::Backtrack(ContextError::new())),
        },
    }
}
