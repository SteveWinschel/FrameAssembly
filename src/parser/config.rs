//! Configuration block, CIDR/netmask validation, flow typing, and range/binding helpers.
//!
//! Centralizes v4.0.0 parsing utilities shared between [`super::parse_program_with_limits`],
//! [`super::parse_module_file`], [`super::statement`], and [`super::validation`]:
//! - [`RESERVED_STDLIB_FLOWS`] and [`is_reserved_stdlib_flow`]
//! - [`parse_config_block`] (`config { ... }`)
//! - [`mask_cidr`], [`parse_cidr_strict`], and [`is_valid_ipv4_netmask`]
//! - [`parse_param_type`], [`parse_duration_ns`], and [`parse_i128_str`]
//! - [`is_stmt_boundary`], [`has_optional_num_arg`], [`is_srcip_dstip_payload_protocol`], and
//!   [`canonical_bindable_slot`]

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::error::{ContextError, ErrMode};
use winnow::prelude::*;
use winnow::token::any;

use crate::ast::{
    Argument, CidrBlock, ConfigBlock, DefaultRule, DefaultValueSpec, ParamType, Protocol,
    RandomGranularity, StdModule, registry,
};
use crate::lexer::Token;

use super::{Stream, parse_raw_string_lit, parse_u8, parse_u16, parse_u64, tag};

/// Globally reserved lowercase standard-library flow names (cannot be redefined by user scripts).
pub const RESERVED_STDLIB_FLOWS: &[&str] = &[
    "arpresolve",
    "dhcpdora",
    "dhcpsarr",
    "dnslookup4",
    "dnslookup6",
    "ndpresolve",
    "ping4",
    "ping6",
    "quichandshake",
    "sctpclose",
    "sctphandshake",
    "sshhandshake",
    "tcpclose",
    "tcphandshake",
    "tcpsend",
    "tlshandshake",
];

/// Returns `true` when `name` matches any globally reserved stdlib flow name (case-insensitive).
#[inline]
#[must_use]
pub fn is_reserved_stdlib_flow(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    RESERVED_STDLIB_FLOWS.binary_search(&lower.as_str()).is_ok()
}

/// Returns `true` when `input` sits at the end of a block or the start of another statement.
#[inline]
pub(crate) fn is_stmt_boundary(input: Stream<'_, '_>) -> bool {
    input.is_empty()
        || matches!(
            input[0].0,
            Token::RBrace | Token::Repeat | Token::Kw("iterate") | Token::Kw("sweep")
        )
        || (input.len() >= 2
            && matches!(
                input[1].0,
                Token::RightArrow | Token::LeftArrow | Token::LParen
            ))
}

/// Returns `true` when an optional numeric modifier (`vlan`, `qinq`, `mpls`) has an immediate
/// numeric argument that does NOT begin the next statement (`1 -> 2` or `1(...)`).
#[inline]
pub(crate) fn has_optional_num_arg(input: Stream<'_, '_>) -> bool {
    input
        .first()
        .is_some_and(|(token, _, _)| matches!(token, Token::Number(_)))
        && !input.get(1).is_some_and(|(next, _, _)| {
            matches!(next, Token::RightArrow | Token::LeftArrow | Token::LParen)
        })
}

/// Returns `true` for host names forbidden from user `host <name>` declarations.
#[inline]
pub(crate) fn is_reserved_host_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "ip" | "ipv4" | "ipv6" | "mac" | "random"
    )
}

/// Returns `true` when `protocol` defines its own payload-level `srcip`/`dstip` modifiers
/// (or `dstip` for `aodv`), so packet-level IP override parsing must yield to the protocol parser.
#[inline]
pub(crate) fn is_srcip_dstip_payload_protocol(proto: Option<&Protocol>, kw: &str) -> bool {
    match proto {
        Some(
            Protocol::Netflow
            | Protocol::Ipfix
            | Protocol::Proxy
            | Protocol::Userlog
            | Protocol::Brp
            | Protocol::Manolito
            | Protocol::Rsvp
            | Protocol::Ipip,
        ) => true,
        Some(Protocol::Aodv) => kw == "dstip",
        _ => false,
    }
}

/// Maps a bindable modifier keyword to its canonical lowercase slot name.
#[must_use]
pub(crate) fn canonical_bindable_slot(kw: &str) -> Option<&'static str> {
    match kw {
        "srcport" => Some("srcport"),
        "dstport" => Some("dstport"),
        "seq" => Some("seq"),
        "acknum" => Some("acknum"),
        "win" | "window" => Some("win"),
        "urgent" => Some("urgent"),
        "mss" => Some("mss"),
        "wscale" => Some("wscale"),
        "tsval" => Some("tsval"),
        "tsecr" => Some("tsecr"),
        "vtag" => Some("vtag"),
        "stream" => Some("stream"),
        "ssn" => Some("ssn"),
        "ppid" => Some("ppid"),
        "tsn" => Some("tsn"),
        "coverage" => Some("coverage"),
        "ccval" => Some("ccval"),
        "cscov" => Some("cscov"),
        "vlan" => Some("vlan"),
        "qinq" => Some("qinq"),
        "innervlan" => Some("innervlan"),
        "pcp" => Some("pcp"),
        "dei" => Some("dei"),
        "mpls" => Some("mpls"),
        "exp" | "tc" => Some("exp"),
        "bos" => Some("bos"),
        "mplsttl" => Some("mplsttl"),
        "srcmac" => Some("srcmac"),
        "dstmac" => Some("dstmac"),
        "ethertype" => Some("ethertype"),
        "dscp" => Some("dscp"),
        "ecn" => Some("ecn"),
        "ttl" => Some("ttl"),
        "flowlabel" => Some("flowlabel"),
        "ipid" => Some("ipid"),
        "fragoffset" => Some("fragoffset"),
        "nextheader" => Some("nextheader"),
        "srcip" => Some("srcip"),
        "dstip" => Some("dstip"),
        "txid" => Some("txid"),
        "qname" => Some("qname"),
        "qtype" => Some("qtype"),
        "rdata" => Some("rdata"),
        "rcode" => Some("rcode"),
        "ansttl" => Some("ansttl"),
        "flags" => Some("flags"),
        "sni" => Some("sni"),
        "yiaddr" => Some("yiaddr"),
        "subnetmask" => Some("subnetmask"),
        "ciaddr" => Some("ciaddr"),
        "siaddr" => Some("siaddr"),
        "giaddr" => Some("giaddr"),
        "netmask" => Some("netmask"),
        "prefix" => Some("prefix"),
        "nlri" => Some("nlri"),
        "withdraw" => Some("withdraw"),
        "nexthop" => Some("nexthop"),
        "asn" => Some("asn"),
        "bgpid" => Some("bgpid"),
        "routerid" => Some("routerid"),
        "areaid" => Some("areaid"),
        "group" => Some("group"),
        "target" => Some("target"),
        "spa" => Some("spa"),
        "tpa" => Some("tpa"),
        "sha" => Some("sha"),
        "tha" => Some("tha"),
        "id" => Some("id"),
        "gateway" => Some("gateway"),
        "version" => Some("version"),
        "body" => Some("body"),
        "uri" => Some("uri"),
        "hosthdr" => Some("hosthdr"),
        "method" => Some("method"),
        "status" => Some("status"),
        "reason" => Some("reason"),
        "user" => Some("user"),
        "community" => Some("community"),
        "oid" => Some("oid"),
        "reqid" => Some("reqid"),
        "spi" => Some("spi"),
        "vni" => Some("vni"),
        "key" => Some("key"),
        "code" => Some("code"),
        "addr" => Some("addr"),
        "port" => Some("port"),
        "data" => Some("data"),
        "payload" => Some("payload"),
        "hexpayload" => Some("hexpayload"),
        "wait" => Some("wait"),
        _ => None,
    }
}

/// Parses a signed decimal or hexadecimal integer literal (`-0x10`, `0x1f`, `-42`, `80`) into `i128`.
pub(crate) fn parse_i128_str(s: &str) -> Option<i128> {
    let (neg, digits) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let abs_val = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        u128::from_str_radix(hex, 16).ok()?
    } else {
        u128::from_str(digits).ok()?
    };
    if neg {
        let min_mag = (i128::MAX as u128).saturating_add(1);
        if abs_val > min_mag {
            return None;
        }
        if abs_val == min_mag {
            Some(i128::MIN)
        } else {
            Some(-(abs_val as i128))
        }
    } else {
        i128::try_from(abs_val).ok()
    }
}

/// Parses a `<u64><ns|us|ms|s|m>` duration literal into nanoseconds with checked multiplication.
pub(crate) fn parse_duration_ns<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<u64> {
    let saved = *input;
    let val = parse_u64(input)?;
    let suffix = match alt((
        tag(Token::Ns).value(1_u64),
        tag(Token::Us).value(1_000_u64),
        tag(Token::Ms).value(1_000_000_u64),
        tag(Token::S).value(1_000_000_000_u64),
        tag(Token::M).value(60_000_000_000_u64),
    ))
    .parse_next(input)
    {
        Ok(unit) => unit,
        Err(_) => {
            *input = saved;
            return Err(ErrMode::Backtrack(ContextError::new()));
        }
    };
    val.checked_mul(suffix).ok_or_else(|| {
        *input = saved;
        ErrMode::Cut(ContextError::new())
    })
}

/// Computes the masked network address for `(addr, prefix_len)`, returning `None` if `prefix_len`
/// exceeds the address width (`32` for IPv4, `128` for IPv6).
#[must_use]
pub(crate) fn mask_cidr(addr: IpAddr, prefix_len: u8) -> Option<IpAddr> {
    match addr {
        IpAddr::V4(v4) if prefix_len <= 32 => {
            let mask = if prefix_len == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix_len)
            };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)))
        }
        IpAddr::V6(v6) if prefix_len <= 128 => {
            let mask = if prefix_len == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix_len)
            };
            Some(IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)))
        }
        _ => None,
    }
}

/// Returns `true` when `addr` is a contiguous IPv4 subnet mask (e.g., `255.255.255.0`).
#[inline]
#[must_use]
pub(crate) fn is_valid_ipv4_netmask(addr: IpAddr) -> bool {
    let IpAddr::V4(v4) = addr else {
        return false;
    };
    let inv = !u32::from(v4);
    inv.wrapping_add(1) & inv == 0
}

/// Parses a contiguous `<ip>/<prefixlen>` CIDR literal, returning `ErrMode::Cut` (rewound to the
/// IP token) when the prefix length is out of range or host bits are non-zero.
pub(crate) fn parse_cidr_strict<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<CidrBlock> {
    let bt = || ErrMode::Backtrack(ContextError::new());
    if input.len() < 3 {
        return Err(bt());
    }
    let (ip_tok, ip_span, ip_slice) = &input[0];
    let (slash_tok, slash_span, _) = &input[1];
    let (len_tok, len_span, len_slice) = &input[2];
    if *slash_tok != Token::Slash
        || ip_span.end != slash_span.start
        || slash_span.end != len_span.start
    {
        return Err(bt());
    }
    let addr = match ip_tok {
        Token::IpAddress(_) | Token::OidStr(_) => IpAddr::from_str(ip_slice).ok(),
        _ => None,
    }
    .ok_or_else(bt)?;
    let Token::Number(_) = len_tok else {
        return Err(bt());
    };
    let prefix_len = u8::from_str(len_slice)
        .ok()
        .ok_or_else(|| ErrMode::Cut(ContextError::new()))?;
    let Some(masked) = mask_cidr(addr, prefix_len) else {
        return Err(ErrMode::Cut(ContextError::new()));
    };
    if masked != addr {
        return Err(ErrMode::Cut(ContextError::new()));
    }
    *input = &input[3..];
    Ok(CidrBlock { addr, prefix_len })
}

/// Checks whether a token slice starts with a valid CIDR token triple (`<ip>/<len>`).
pub(crate) fn is_cidr_triple(input: Stream<'_, '_>) -> bool {
    if input.len() < 3 {
        return false;
    }
    let (ip_tok, ip_span, ip_slice) = &input[0];
    let (slash_tok, slash_span, _) = &input[1];
    let (len_tok, len_span, len_slice) = &input[2];
    *slash_tok == Token::Slash
        && ip_span.end == slash_span.start
        && slash_span.end == len_span.start
        && matches!(ip_tok, Token::IpAddress(_) | Token::OidStr(_))
        && IpAddr::from_str(ip_slice).is_ok()
        && matches!(len_tok, Token::Number(_))
        && u8::from_str(len_slice).is_ok()
}

/// Maps a strict-lowercase keyword to its [`ParamType`] variant.
#[inline]
#[must_use]
pub(crate) fn param_type_from_kw(kw: &str) -> Option<ParamType> {
    match kw {
        "host" => Some(ParamType::Host),
        "ip" => Some(ParamType::Ip),
        "ipv4" => Some(ParamType::Ipv4),
        "ipv6" => Some(ParamType::Ipv6),
        "cidr" => Some(ParamType::Cidr),
        "netmask" => Some(ParamType::Netmask),
        "mac" => Some(ParamType::Mac),
        "port" => Some(ParamType::Port),
        "vlan" => Some(ParamType::Vlan),
        "time" => Some(ParamType::Time),
        "int" => Some(ParamType::Int),
        "text" => Some(ParamType::Text),
        "hex" => Some(ParamType::Hex),
        "oid" => Some(ParamType::Oid),
        _ => None,
    }
}

/// Maps a strict-lowercase keyword to its [`StdModule`] variant.
#[inline]
#[must_use]
fn std_module_from_kw(kw: &str) -> Option<StdModule> {
    match kw {
        "tcp" => Some(StdModule::Tcp),
        "sctp" => Some(StdModule::Sctp),
        "arp" => Some(StdModule::Arp),
        "ndp" => Some(StdModule::Ndp),
        "icmp" => Some(StdModule::Icmp),
        "tls" => Some(StdModule::Tls),
        "dns" => Some(StdModule::Dns),
        "dhcp" => Some(StdModule::Dhcp),
        "ssh" => Some(StdModule::Ssh),
        "quic" => Some(StdModule::Quic),
        "std" => Some(StdModule::Std),
        _ => None,
    }
}

/// Parses a mandatory `perhost`, `perconnection`, or `perpacket` random-default granularity.
fn parse_random_granularity<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<RandomGranularity> {
    any.verify_map(
        |(tok, _, slice): (Token<'a>, _, &'a str)| match (tok, slice) {
            (Token::Kw("perhost"), _) => Some(RandomGranularity::PerHost),
            (Token::Kw("perconnection"), _) => Some(RandomGranularity::PerConnection),
            (Token::Kw("perpacket"), _) => Some(RandomGranularity::PerPacket),
            _ => None,
        },
    )
    .parse_next(input)
}

/// Parses an `LL(1)` `default* [<proto>] <val | random perhost|perconnection|perpacket>` directive.
fn parse_default_rule<'i, 'a, T, F>(
    input: &mut Stream<'i, 'a>,
    kw_span: core::ops::Range<usize>,
    rules: &mut Vec<DefaultRule<T>>,
    parse_fixed: F,
) -> PResult<()>
where
    F: Fn(&mut Stream<'i, 'a>) -> PResult<T>,
{
    let rule_start_input = *input;
    let Some((first_tok, _, first_slice)) = input.first().cloned() else {
        return Err(ErrMode::Cut(ContextError::new()));
    };

    let (protocol, proto_slice_present) = match first_tok {
        Token::Kw("random") | Token::Number(_) => (None, false),
        Token::Kw(kw) => {
            if let Some(meta) = registry::protocol_by_keyword(kw) {
                *input = &input[1..];
                (Some(meta.protocol), true)
            } else {
                let _ = first_slice;
                return Err(ErrMode::Cut(ContextError::new()));
            }
        }
        _ => return Err(ErrMode::Cut(ContextError::new())),
    };

    if rules.iter().any(|existing| existing.protocol == protocol) {
        *input = rule_start_input;
        return Err(ErrMode::Cut(ContextError::new()));
    }

    let _ = proto_slice_present;
    let val_start = *input;
    let value = if matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("random"))) {
        *input = &input[1..];
        let gran = match parse_random_granularity(input) {
            Ok(g) => g,
            Err(_) => {
                *input = val_start;
                return Err(ErrMode::Cut(ContextError::new()));
            }
        };
        DefaultValueSpec::Random(gran)
    } else {
        let fixed = match parse_fixed(input) {
            Ok(v) => v,
            Err(_) => {
                *input = val_start;
                return Err(ErrMode::Cut(ContextError::new()));
            }
        };
        DefaultValueSpec::Fixed(fixed)
    };

    let consumed = rule_start_input.len().saturating_sub(input.len());
    let end = if consumed > 0 {
        rule_start_input[consumed - 1].1.end
    } else {
        kw_span.end
    };
    rules.push(DefaultRule {
        protocol,
        value,
        span: (kw_span.start, end.saturating_sub(kw_span.start)),
    });
    Ok(())
}

/// Parses a single range endpoint (`int`, `ip`, or parameter variable; rejects `random`, MAC, OID, duration).
pub(crate) fn parse_range_bound<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<Argument<'a>> {
    let bt = || ErrMode::Backtrack(ContextError::new());
    let Some((tok, _, slice)) = input.first().cloned() else {
        return Err(bt());
    };
    match tok {
        Token::Number(_) => {
            // Forbid duration literals as range bounds (`1ms..10ms`).
            if input.get(1).is_some_and(|(next, _, _)| {
                matches!(
                    next,
                    Token::Ns | Token::Us | Token::Ms | Token::S | Token::M
                )
            }) {
                return Err(bt());
            }
            let val = parse_i128_str(slice).ok_or_else(bt)?;
            *input = &input[1..];
            Ok(Argument::Int(val))
        }
        Token::IpAddress(_) => {
            let ip = IpAddr::from_str(slice).ok().ok_or_else(bt)?;
            *input = &input[1..];
            Ok(Argument::Ip(ip))
        }
        Token::Kw("random") => Err(bt()),
        Token::Ident(name) | Token::Kw(name) => {
            *input = &input[1..];
            Ok(Argument::Variable(name))
        }
        _ => Err(bt()),
    }
}

/// Parses a top-level `config { ... }` block (`Token::Kw("config")` at top level only).
pub(crate) fn parse_config_block<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ConfigBlock<'a>> {
    let (_, cfg_span) = tag(Token::Kw("config")).parse_next(input)?;
    let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;
    let mut cfg = ConfigBlock::default();
    let mut has_seed = false;
    let mut has_random_wait = false;
    let mut has_random_payload = false;
    let mut has_capture_start = false;
    let mut has_max_mtu = false;

    while let Some((tok, dir_span, _)) = input.first().cloned() {
        if tok == Token::RBrace {
            break;
        }
        let saved = *input;
        *input = &input[1..];
        match tok {
            Token::Kw("use") => {
                let Some((mod_tok, mod_span, mod_slice)) = input.first().cloned() else {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                };
                if let Token::Kw(kw) | Token::Ident(kw) = mod_tok
                    && let Some(module) = std_module_from_kw(kw)
                {
                    *input = &input[1..];
                    cfg.uses
                        .push((module, (dir_span.start, mod_span.end - dir_span.start)));
                } else {
                    let _ = mod_slice;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
            }
            Token::Kw("import") => {
                let raw_span = input.first().map(|(_, s, _)| s.clone());
                let raw = match parse_raw_string_lit(input) {
                    Ok(s) => s,
                    Err(_) => return Err(ErrMode::Cut(ContextError::new())),
                };
                let unescaped = match super::unescape_string(raw) {
                    Ok(s) if !s.is_empty() => s,
                    _ => {
                        *input = saved;
                        return Err(ErrMode::Cut(ContextError::new()));
                    }
                };
                let end = raw_span.map_or(dir_span.end, |s| s.end);
                cfg.imports.push((
                    unescaped,
                    (dir_span.start, end.saturating_sub(dir_span.start)),
                ));
            }
            Token::Kw("randomseed") => {
                if has_seed {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let seed = cut_err(parse_u64).parse_next(input)?;
                cfg.random_seed = Some(seed);
                has_seed = true;
            }
            Token::Kw("randomip") => {
                let cidr_start = *input;
                let cidr = match parse_cidr_strict(input) {
                    Ok(c) => c,
                    Err(_) => {
                        *input = cidr_start;
                        return Err(ErrMode::Cut(ContextError::new()));
                    }
                };
                match cidr.addr {
                    IpAddr::V4(_) => {
                        if cfg.random_ipv4.is_some() {
                            *input = cidr_start;
                            return Err(ErrMode::Cut(ContextError::new()));
                        }
                        cfg.random_ipv4 = Some(cidr);
                    }
                    IpAddr::V6(_) => {
                        if cfg.random_ipv6.is_some() {
                            *input = cidr_start;
                            return Err(ErrMode::Cut(ContextError::new()));
                        }
                        cfg.random_ipv6 = Some(cidr);
                    }
                }
            }
            Token::Kw("randomwait") => {
                if has_random_wait {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let ns = cut_err(parse_duration_ns).parse_next(input)?;
                cfg.random_wait_ns = Some(ns);
                has_random_wait = true;
            }
            Token::Kw("randompayloadlength") => {
                if has_random_payload {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let len_start = *input;
                let raw_len = cut_err(parse_u64).parse_next(input)?;
                let Ok(len_usize) = usize::try_from(raw_len) else {
                    *input = len_start;
                    return Err(ErrMode::Cut(ContextError::new()));
                };
                cfg.random_payload_length = Some(len_usize);
                has_random_payload = true;
            }
            Token::Kw("defaultwait") => {
                parse_default_rule(input, dir_span, &mut cfg.default_wait, parse_duration_ns)?;
            }
            Token::Kw("defaultttl") => {
                parse_default_rule(input, dir_span, &mut cfg.default_ttl, parse_u8)?;
            }
            Token::Kw("defaultsrcport") => {
                parse_default_rule(input, dir_span, &mut cfg.default_srcport, parse_u16)?;
            }
            Token::Kw("defaultwindow") => {
                parse_default_rule(input, dir_span, &mut cfg.default_window, parse_u16)?;
            }
            Token::Kw("defaultipid") => {
                parse_default_rule(input, dir_span, &mut cfg.default_ipid, parse_u16)?;
            }
            Token::Kw("capturestart") => {
                if has_capture_start {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let val_start = *input;
                let secs = cut_err(parse_u64).parse_next(input)?;
                if secs > u64::from(u32::MAX) {
                    *input = val_start;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                cfg.capture_start_sec = Some(secs);
                has_capture_start = true;
            }
            Token::Kw("maxmtu") => {
                if has_max_mtu {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let val_start = *input;
                let mtu = cut_err(parse_u64).parse_next(input)?;
                if !(68..=65535).contains(&mtu) {
                    *input = val_start;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                cfg.max_mtu = Some(mtu as u32);
                has_max_mtu = true;
            }
            Token::Kw("typing") => {
                if !matches!(input.first().map(|(t, _, _)| t), Some(Token::Kw("static"))) {
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                *input = &input[1..];
                cfg.typing_static = true;
            }
            Token::Kw("implicitsweep") => {
                cfg.implicit_sweep = true;
            }
            _ => {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            }
        }
    }

    let (_, rbrace_span) = cut_err(tag(Token::RBrace)).parse_next(input)?;
    cfg.span = (cfg_span.start, rbrace_span.end - cfg_span.start);
    Ok(cfg)
}

/// Unit tests for CIDR masking and contiguous IPv4 netmask validation.
#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    /// Verifies contiguous IPv4 netmask validation and CIDR zeroing edge cases.
    #[test]
    fn test_cidr_mask_and_netmask() {
        assert_eq!(
            mask_cidr("10.20.0.5".parse().unwrap(), 24),
            Some("10.20.0.0".parse().unwrap())
        );
        assert_eq!(
            mask_cidr("10.20.0.5".parse().unwrap(), 0),
            Some("0.0.0.0".parse().unwrap())
        );
        assert_eq!(
            mask_cidr("2001:db8::1".parse().unwrap(), 32),
            Some("2001:db8::".parse().unwrap())
        );
        assert_eq!(mask_cidr("10.0.0.1".parse().unwrap(), 33), None);
        assert_eq!(mask_cidr("2001:db8::1".parse().unwrap(), 129), None);

        assert!(is_valid_ipv4_netmask("255.255.255.0".parse().unwrap()));
        assert!(is_valid_ipv4_netmask("255.255.255.255".parse().unwrap()));
        assert!(is_valid_ipv4_netmask("0.0.0.0".parse().unwrap()));
        assert!(!is_valid_ipv4_netmask("255.255.0.255".parse().unwrap()));
        assert!(!is_valid_ipv4_netmask("255.0.255.0".parse().unwrap()));
        assert!(!is_valid_ipv4_netmask("fe80::1".parse().unwrap()));
    }
}
