//! Configuration block, CIDR/netmask validation, RFC 3339 timestamps, flow typing, and range/binding helpers.
//!
//! Centralizes v4.0.0 parsing utilities shared between [`super::parse_program_with_limits`],
//! [`super::parse_module_file`], [`super::statement`], and [`super::validation`]:
//! - [`RESERVED_STDLIB_FLOWS`] and [`is_reserved_stdlib_flow`]
//! - [`parse_config_block`] (scoped `config { mtu ... capturestart ... typing ... modules { ... } random { ... } defaults { ... } }`)
//! - [`parse_rfc3339_utc_secs`] (zero-crate Howard Hinnant `days_from_civil` UTC validator)
//! - [`mask_cidr`], [`parse_cidr_strict`], and [`is_valid_ipv4_netmask`]
//! - [`param_type_from_kw`], [`parse_duration_ns`], and [`parse_i128_str`]
//! - [`is_stmt_boundary`], [`has_optional_num_arg`], [`is_srcip_dstip_payload_protocol`], and
//!   [`canonical_bindable_slot`]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::error::{ContextError, ErrMode};
use winnow::prelude::*;
use winnow::token::any;

use crate::ast::{
    Argument, CidrBlock, ConfigBlock, DefaultValueSpec, ParamType, Protocol, RandomGranularity,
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
    "ping",
    "quichandshake",
    "sctpclose",
    "sctphandshake",
    "sshhandshake",
    "tcpclose",
    "tcphandshake",
    "tcpreset",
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
            Token::RBrace | Token::Copies | Token::Iterations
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

/// Returns `true` when `slot` is allowed on a frame whose protocol is bound via `protocol_param`.
#[inline]
#[must_use]
pub(crate) fn is_universal_protocol_param_slot(slot: &str) -> bool {
    matches!(
        slot,
        "wait"
            | "payload"
            | "hexpayload"
            | "comment"
            | "srcmac"
            | "dstmac"
            | "ethertype"
            | "vlan"
            | "pcp"
            | "dei"
            | "qinq"
            | "innervlan"
            | "mpls"
            | "exp"
            | "bos"
            | "mplsttl"
            | "dscp"
            | "ecn"
            | "ttl"
            | "flowlabel"
            | "ipid"
            | "fragoffset"
            | "srcip"
            | "dstip"
            | "srcport"
            | "dstport"
    )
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

/// Returns `true` when `token` is one of the 7 duration unit suffixes (`ns`..`d`).
#[inline]
#[must_use]
pub(crate) const fn is_duration_unit(token: Token<'_>) -> bool {
    matches!(
        token,
        Token::Ns | Token::Us | Token::Ms | Token::S | Token::M | Token::H | Token::D
    )
}

/// Parses a `<u64><ns|us|ms|s|m|h|d>` duration literal into nanoseconds with checked multiplication.
pub(crate) fn parse_duration_ns<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<u64> {
    let saved = *input;
    let val = parse_u64(input)?;
    let suffix = match alt((
        tag(Token::Ns).value(1_u64),
        tag(Token::Us).value(1_000_u64),
        tag(Token::Ms).value(1_000_000_u64),
        tag(Token::S).value(1_000_000_000_u64),
        tag(Token::M).value(60_000_000_000_u64),
        tag(Token::H).value(3_600_000_000_000_u64),
        tag(Token::D).value(86_400_000_000_000_u64),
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

/// Returns the number of days since `1970-01-01` for a proleptic Gregorian calendar date using
/// Howard Hinnant's `days_from_civil` algorithm.
#[inline]
#[must_use]
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year.rem_euclid(400) as u64;
    let shifted_month = u64::from(if month > 2 { month - 3 } else { month + 9 });
    let day_of_year = (153 * shifted_month + 2) / 5 + u64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era as i64 - 719_468
}

/// Returns `true` when `year` is a proleptic Gregorian leap year.
#[inline]
#[must_use]
fn is_leap_year(year: i64) -> bool {
    (year.rem_euclid(4) == 0 && year.rem_euclid(100) != 0) || year.rem_euclid(400) == 0
}

/// Parses an exact-width ASCII decimal slice of length `expected_len`.
fn parse_fixed_digits(bytes: &[u8], expected_len: usize) -> Option<u32> {
    if bytes.len() != expected_len || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let text = core::str::from_utf8(bytes).ok()?;
    text.parse::<u32>().ok()
}

/// Validates and converts an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac]Z`, allowing
/// lowercase `t`/`z`) into Unix epoch seconds within `0..=u32::MAX`.
#[must_use]
pub(crate) fn parse_rfc3339_utc_secs(s: &str) -> Option<u64> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = i64::from(parse_fixed_digits(&bytes[0..4], 4)?);
    let month = parse_fixed_digits(&bytes[5..7], 2)?;
    let day = parse_fixed_digits(&bytes[8..10], 2)?;
    let hour = parse_fixed_digits(&bytes[11..13], 2)?;
    let minute = parse_fixed_digits(&bytes[14..16], 2)?;
    let second = parse_fixed_digits(&bytes[17..19], 2)?;

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }

    let suffix = &bytes[19..];
    match suffix {
        [b'Z' | b'z'] => {}
        [b'.', frac @ .., b'Z' | b'z']
            if !frac.is_empty() && frac.iter().all(u8::is_ascii_digit) => {}
        _ => return None,
    }

    let days = days_from_civil(year, month, day);
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?;
    if total_secs < 0 {
        return None;
    }
    let secs = u64::try_from(total_secs).ok()?;
    (secs <= u64::from(u32::MAX)).then_some(secs)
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

/// Maps a strict-lowercase keyword to its [`ParamType`] variant (15 datatypes).
#[inline]
#[must_use]
pub(crate) fn param_type_from_kw(kw: &str) -> Option<ParamType> {
    match kw {
        "host" => Some(ParamType::Host),
        "protocol" => Some(ParamType::Protocol),
        "ip" => Some(ParamType::Ip),
        "ipv4" => Some(ParamType::Ipv4),
        "ipv6" => Some(ParamType::Ipv6),
        "cidr" => Some(ParamType::Cidr),
        "netmask" => Some(ParamType::Netmask),
        "mac" => Some(ParamType::Mac),
        "port" => Some(ParamType::Port),
        "vlan" => Some(ParamType::Vlan),
        "duration" => Some(ParamType::Duration),
        "int" => Some(ParamType::Int),
        "string" => Some(ParamType::String),
        "hex" => Some(ParamType::Hex),
        "oid" => Some(ParamType::Oid),
        _ => None,
    }
}

/// Extracts the raw keyword/identifier slice inside `config { ... }` so config keys never collide
/// with global protocol or modifier tokens.
#[inline]
fn raw_config_key<'a>(tok: Token<'a>, slice: &'a str) -> Option<&'a str> {
    tok.as_keyword().or(match tok {
        Token::Ident(_) => Some(slice),
        _ => None,
    })
}

/// Parses a mandatory `host`, `session`, or `packet` granularity inside `config { defaults { ... } }`.
fn parse_random_granularity<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<RandomGranularity> {
    any.verify_map(
        |(tok, _, slice): (Token<'a>, _, &'a str)| match raw_config_key(tok, slice)? {
            "host" => Some(RandomGranularity::Host),
            "session" => Some(RandomGranularity::Session),
            "packet" => Some(RandomGranularity::Packet),
            _ => None,
        },
    )
    .parse_next(input)
}

/// Parses a flat `defaults { ... }` entry value (`<fixed> | random host|session|packet`).
fn parse_default_value<'i, 'a, T, F>(
    input: &mut Stream<'i, 'a>,
    parse_fixed: F,
) -> PResult<DefaultValueSpec<T>>
where
    F: Fn(&mut Stream<'i, 'a>) -> PResult<T>,
{
    let val_start = *input;
    let Some((tok, _, slice)) = input.first().cloned() else {
        return Err(ErrMode::Cut(ContextError::new()));
    };
    if raw_config_key(tok, slice) == Some("random") {
        *input = &input[1..];
        let gran = match parse_random_granularity(input) {
            Ok(g) => g,
            Err(_) => {
                *input = val_start;
                return Err(ErrMode::Cut(ContextError::new()));
            }
        };
        Ok(DefaultValueSpec::Random(gran))
    } else {
        match parse_fixed(input) {
            Ok(val) => Ok(DefaultValueSpec::Fixed(val)),
            Err(_) => {
                *input = val_start;
                Err(ErrMode::Cut(ContextError::new()))
            }
        }
    }
}

/// Parses a `config { modules { ... } }` sub-block accepting bare identifiers/keywords or quoted paths.
fn parse_modules_block<'i, 'a>(
    input: &mut Stream<'i, 'a>,
    cfg: &mut ConfigBlock<'a>,
) -> PResult<()> {
    let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;
    while let Some((tok, span, slice)) = input.first().cloned() {
        if tok == Token::RBrace {
            break;
        }
        let saved = *input;
        match tok {
            Token::StringLit(_) => {
                let raw = match parse_raw_string_lit(input) {
                    Ok(s) => s,
                    Err(_) => {
                        *input = saved;
                        return Err(ErrMode::Cut(ContextError::new()));
                    }
                };
                let unescaped = match super::unescape_string(raw) {
                    Ok(s) if !s.is_empty() => s,
                    _ => {
                        *input = saved;
                        return Err(ErrMode::Cut(ContextError::new()));
                    }
                };
                cfg.modules
                    .push((unescaped, (span.start, span.end.saturating_sub(span.start))));
            }
            _ if raw_config_key(tok, slice).is_some() => {
                *input = &input[1..];
                cfg.modules.push((
                    alloc::string::ToString::to_string(slice),
                    (span.start, span.end.saturating_sub(span.start)),
                ));
            }
            _ => {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            }
        }
    }
    let _ = cut_err(tag(Token::RBrace)).parse_next(input)?;
    Ok(())
}

/// Parses a `config { random { ... } }` sub-block (`seed`, `ip`, `wait d[..d]`, `payload n[..n]`).
fn parse_random_block<'i, 'a>(
    input: &mut Stream<'i, 'a>,
    cfg: &mut ConfigBlock<'a>,
) -> PResult<()> {
    let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;
    let mut has_seed = false;
    let mut has_wait = false;
    let mut has_payload = false;

    while let Some((tok, _, slice)) = input.first().cloned() {
        if tok == Token::RBrace {
            break;
        }
        let saved = *input;
        let Some(key) = raw_config_key(tok, slice) else {
            return Err(ErrMode::Cut(ContextError::new()));
        };
        *input = &input[1..];
        match key {
            "seed" => {
                if has_seed {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let seed = cut_err(parse_u64).parse_next(input)?;
                cfg.random_seed = Some(seed);
                has_seed = true;
            }
            "ip" => {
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
            "wait" => {
                if has_wait {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let min_start = *input;
                let min_ns = cut_err(parse_duration_ns).parse_next(input)?;
                let max_ns = if matches!(input.first().map(|(t, _, _)| t), Some(Token::DotDot)) {
                    *input = &input[1..];
                    let val = cut_err(parse_duration_ns).parse_next(input)?;
                    if val < min_ns {
                        *input = min_start;
                        return Err(ErrMode::Cut(ContextError::new()));
                    }
                    val
                } else {
                    min_ns
                };
                cfg.random_wait_ns = Some((min_ns, max_ns));
                has_wait = true;
            }
            "payload" => {
                if has_payload {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let min_start = *input;
                let raw_min = cut_err(parse_u64).parse_next(input)?;
                let Ok(min_bytes) = usize::try_from(raw_min) else {
                    *input = min_start;
                    return Err(ErrMode::Cut(ContextError::new()));
                };
                let max_bytes = if matches!(input.first().map(|(t, _, _)| t), Some(Token::DotDot)) {
                    *input = &input[1..];
                    let max_start = *input;
                    let raw_max = cut_err(parse_u64).parse_next(input)?;
                    let Ok(parsed_max) = usize::try_from(raw_max) else {
                        *input = max_start;
                        return Err(ErrMode::Cut(ContextError::new()));
                    };
                    if parsed_max < min_bytes {
                        *input = min_start;
                        return Err(ErrMode::Cut(ContextError::new()));
                    }
                    parsed_max
                } else {
                    min_bytes
                };
                cfg.random_payload_bytes = Some((min_bytes, max_bytes));
                has_payload = true;
            }
            _ => {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            }
        }
    }
    let _ = cut_err(tag(Token::RBrace)).parse_next(input)?;
    Ok(())
}

/// Parses a flat `config { defaults { ... } }` sub-block (`wait`, `ttl`, `srcport`, `win|window`, `ipid`).
fn parse_defaults_block<'i, 'a>(
    input: &mut Stream<'i, 'a>,
    cfg: &mut ConfigBlock<'a>,
) -> PResult<()> {
    let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;
    while let Some((tok, _, slice)) = input.first().cloned() {
        if tok == Token::RBrace {
            break;
        }
        let saved = *input;
        let Some(key) = raw_config_key(tok, slice) else {
            return Err(ErrMode::Cut(ContextError::new()));
        };
        *input = &input[1..];
        match key {
            "wait" => {
                if cfg.default_wait.is_some() {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                cfg.default_wait = Some(parse_default_value(input, parse_duration_ns)?);
            }
            "ttl" => {
                if cfg.default_ttl.is_some() {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                cfg.default_ttl = Some(parse_default_value(input, parse_u8)?);
            }
            "srcport" => {
                if cfg.default_srcport.is_some() {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                cfg.default_srcport = Some(parse_default_value(input, parse_u16)?);
            }
            "win" | "window" => {
                if cfg.default_window.is_some() {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                cfg.default_window = Some(parse_default_value(input, parse_u16)?);
            }
            "ipid" => {
                if cfg.default_ipid.is_some() {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                cfg.default_ipid = Some(parse_default_value(input, parse_u16)?);
            }
            _ => {
                *input = saved;
                return Err(ErrMode::Cut(ContextError::new()));
            }
        }
    }
    let _ = cut_err(tag(Token::RBrace)).parse_next(input)?;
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
            // Forbid duration literals as range bounds (`1ms..10ms`, `1h..2h`, `1d..2d`).
            if input
                .get(1)
                .is_some_and(|(next, _, _)| is_duration_unit(*next))
            {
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
        _ if tok.is_keyword() || matches!(tok, Token::Ident(_)) => {
            *input = &input[1..];
            Ok(Argument::Variable(slice))
        }
        _ => Err(bt()),
    }
}

/// Parses a top-level scoped `config { ... }` block contextually by raw token slice.
pub(crate) fn parse_config_block<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ConfigBlock<'a>> {
    let (_, cfg_span) = tag(Token::Kw("config")).parse_next(input)?;
    let _ = cut_err(tag(Token::LBrace)).parse_next(input)?;
    let mut cfg = ConfigBlock::default();
    let mut has_mtu = false;
    let mut has_capture_start = false;
    let mut has_typing = false;
    let mut has_modules = false;
    let mut has_random = false;
    let mut has_defaults = false;

    while let Some((tok, _, slice)) = input.first().cloned() {
        if tok == Token::RBrace {
            break;
        }
        let saved = *input;
        let Some(key) = raw_config_key(tok, slice) else {
            return Err(ErrMode::Cut(ContextError::new()));
        };
        *input = &input[1..];
        match key {
            "mtu" => {
                if has_mtu {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let val_start = *input;
                let mtu = cut_err(parse_u64).parse_next(input)?;
                if !(68..=65535).contains(&mtu) {
                    *input = val_start;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                cfg.mtu = Some(mtu as u32);
                has_mtu = true;
            }
            "capturestart" => {
                if has_capture_start {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let val_start = *input;
                if matches!(input.first().map(|(t, _, _)| t), Some(Token::StringLit(_))) {
                    let raw = cut_err(parse_raw_string_lit).parse_next(input)?;
                    let unescaped = match super::unescape_string(raw) {
                        Ok(s) => s,
                        Err(_) => {
                            *input = val_start;
                            return Err(ErrMode::Cut(ContextError::new()));
                        }
                    };
                    let Some(secs) = parse_rfc3339_utc_secs(&unescaped) else {
                        *input = val_start;
                        return Err(ErrMode::Cut(ContextError::new()));
                    };
                    cfg.capture_start_sec = Some(secs);
                } else {
                    let secs = cut_err(parse_u64).parse_next(input)?;
                    if secs > u64::from(u32::MAX) {
                        *input = val_start;
                        return Err(ErrMode::Cut(ContextError::new()));
                    }
                    cfg.capture_start_sec = Some(secs);
                }
                has_capture_start = true;
            }
            "typing" => {
                if has_typing {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                let val_start = *input;
                let Some((mode_tok, _, mode_slice)) = input.first().cloned() else {
                    return Err(ErrMode::Cut(ContextError::new()));
                };
                match raw_config_key(mode_tok, mode_slice) {
                    Some("implicit") => cfg.typing_explicit = Some(false),
                    Some("explicit") => cfg.typing_explicit = Some(true),
                    _ => {
                        *input = val_start;
                        return Err(ErrMode::Cut(ContextError::new()));
                    }
                }
                *input = &input[1..];
                has_typing = true;
            }
            "modules" => {
                if has_modules {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                parse_modules_block(input, &mut cfg)?;
                has_modules = true;
            }
            "random" => {
                if has_random {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                parse_random_block(input, &mut cfg)?;
                has_random = true;
            }
            "defaults" => {
                if has_defaults {
                    *input = saved;
                    return Err(ErrMode::Cut(ContextError::new()));
                }
                parse_defaults_block(input, &mut cfg)?;
                has_defaults = true;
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

/// Unit tests for CIDR masking, netmask validation, and RFC 3339 UTC timestamp parsing.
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

    /// Verifies strict RFC 3339 UTC timestamp parsing including leap years and range limits.
    #[test]
    fn test_parse_rfc3339_utc_secs() {
        assert_eq!(parse_rfc3339_utc_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc_secs("2024-02-29t12:30:45.123z"),
            Some(1_709_209_845)
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2106-02-07T06:28:15Z"),
            Some(u64::from(u32::MAX))
        );
        assert_eq!(parse_rfc3339_utc_secs("2106-02-07T06:28:16Z"), None);
        assert_eq!(parse_rfc3339_utc_secs("2023-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_utc_secs("2025-01-01T00:00:00+01:00"), None);
        assert_eq!(parse_rfc3339_utc_secs("2025-01-01T00:00:00.Z"), None);
        assert_eq!(parse_rfc3339_utc_secs("1969-12-31T23:59:59Z"), None);
    }
}
