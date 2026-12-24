//! Simple Network Management Protocol (SNMPv1, SNMPv2c, and SNMPv3) field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 1157 (`snmp1`), RFC 3416
//! (`snmp2`), and RFC 3414 User-based Security Model (`snmp3`) protocol data units in FrameAssembly
//! `.frasm` specifications. It recognizes community strings (`community`), USM security parameters
//! (`user`, `engineid`, `engineboots`, `enginetime`, `contextname`, `auth`, `priv`), trap headers
//! (`enterprise`, `agentip`, `gentrap`, `spectrap`, `sysuptime`), PDU types (`get`, `set`,
//! `response`, `trap`, `inform`, `getnext`, `getbulk`), and typed ASN.1 `varbind` entries.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;
use winnow::token::any;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{
    ParsedField, Stream, parse_i32, parse_ip, parse_raw_string_lit, parse_str_val, parse_u32,
    parse_u64, tag,
};

/// Helper to parse an OID string, 4-arc IPv4-shaped numeric OID, or validated quoted OID string.
fn parse_oid_val<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<&'a str> {
    if matches!(input.first(), Some((Token::StringLit(_), _, _))) {
        return parse_raw_string_lit(input);
    }
    any.verify_map(|(t, _, _)| match t {
        Token::OidStr(s) => Some(s),
        Token::IpAddress(s) if !s.contains(':') => Some(s),
        _ => None,
    })
    .parse_next(input)
}

/// Helper to parse an OID field.
fn parse_oid<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let (_, span) = tag(Token::Kw("oid")).parse_next(input)?;
    let val = cut_err(parse_oid_val).parse_next(input)?;
    Ok(ParsedField::Oid(val, (span.start, span.end - span.start)))
}

/// Helper to parse an Enterprise OID field.
fn parse_enterprise<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let (_, span) = tag(Token::Kw("enterprise")).parse_next(input)?;
    let val = cut_err(parse_oid_val).parse_next(input)?;
    Ok(ParsedField::Enterprise(
        val,
        (span.start, span.end - span.start),
    ))
}

/// Helper to parse a single VarBind AST entry.
fn parse_varbind<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let (_, span) = tag(Token::Kw("varbind")).parse_next(input)?;
    let oid = cut_err(parse_oid_val).parse_next(input)?;
    let val = cut_err(alt((
        tag(Token::NullVal).value(VarBindType::Null),
        (tag(Token::Kw("string")), cut_err(parse_raw_string_lit))
            .map(|(_, s)| VarBindType::String(s)),
        (tag(Token::Kw("int")), cut_err(parse_i32)).map(|(_, v)| VarBindType::Int(v)),
        (tag(Token::Kw("timeticks")), cut_err(parse_u32)).map(|(_, v)| VarBindType::TimeTicks(v)),
        (tag(Token::Kw("ipval")), cut_err(parse_ip)).map(|(_, i)| VarBindType::Ip(i)),
        (tag(Token::Kw("oidval")), cut_err(parse_oid_val)).map(|(_, s)| VarBindType::OidVal(s)),
        (tag(Token::Kw("counter32")), cut_err(parse_u32)).map(|(_, v)| VarBindType::Counter32(v)),
        (tag(Token::Kw("gauge32")), cut_err(parse_u32)).map(|(_, v)| VarBindType::Gauge32(v)),
        (tag(Token::Kw("counter64")), cut_err(parse_u64)).map(|(_, v)| VarBindType::Counter64(v)),
    )))
    .parse_next(input)?;
    Ok(ParsedField::VarBind(
        VarBindAst { oid, val },
        (span.start, span.end - span.start),
    ))
}

/// Helper to parse SNMPv3 authentication parameters.
fn parse_auth<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let (_, span) = tag(Token::Kw("auth")).parse_next(input)?;
    let auth_type = cut_err(alt((
        tag(Token::Kw("md5")).value(SnmpAuthType::Md5),
        tag(Token::Kw("sha")).value(SnmpAuthType::Sha),
        tag(Token::Kw("sha256")).value(SnmpAuthType::Sha256),
        tag(Token::Kw("sha384")).value(SnmpAuthType::Sha384),
        tag(Token::Kw("sha512")).value(SnmpAuthType::Sha512),
    )))
    .parse_next(input)?;
    let pass = cut_err(parse_raw_string_lit).parse_next(input)?;
    Ok(ParsedField::Auth(
        auth_type,
        pass,
        (span.start, span.end - span.start),
    ))
}

/// Helper to parse SNMPv3 privacy parameters.
fn parse_priv<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let (_, span) = tag(Token::Kw("priv")).parse_next(input)?;
    let priv_type = cut_err(alt((
        tag(Token::Kw("des")).value(SnmpPrivType::Des),
        tag(Token::Kw("aes")).value(SnmpPrivType::Aes),
    )))
    .parse_next(input)?;
    let pass = cut_err(parse_raw_string_lit).parse_next(input)?;
    Ok(ParsedField::Priv(
        priv_type,
        pass,
        (span.start, span.end - span.start),
    ))
}

/// Parses an SNMP protocol or modifier field from a token stream.
pub(crate) fn parse_snmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("snmp1"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Snmp1, (s.start, s.len()))),
            tag(Token::Kw("snmp2"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Snmp2, (s.start, s.len()))),
            tag(Token::Kw("snmp3"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Snmp3, (s.start, s.len()))),
            (tag(Token::Kw("community")), cut_err(parse_raw_string_lit))
                .map(|((_, s), v)| ParsedField::Community(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("user")), parse_str_val)
                .map(|((_, s), v)| ParsedField::User(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("sysuptime")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::SysUpTime(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("agentip")), cut_err(parse_ip))
                .map(|((_, s), v)| ParsedField::AgentIp(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("gentrap")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::GenTrap(v, (s.start, s.end - s.start))),
        )),
        alt((
            (tag(Token::Kw("spectrap")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::SpecTrap(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("engineid")), cut_err(parse_raw_string_lit))
                .map(|((_, s), v)| ParsedField::EngineId(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("engineboots")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::EngineBoots(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("enginetime")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::EngineTime(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("contextname")), cut_err(parse_raw_string_lit))
                .map(|((_, s), v)| ParsedField::ContextName(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("nonrepeaters")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::NonRepeaters(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("maxrepetitions")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::MaxRepetitions(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("reqid")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::ReqId(v, (s.start, s.end - s.start))),
        )),
        alt((
            parse_oid,
            parse_enterprise,
            parse_varbind,
            parse_auth,
            parse_priv,
        )),
        alt((
            tag(Token::Kw("trap"))
                .map(|(_, s)| ParsedField::PduType(SnmpPduType::Trap, (s.start, s.len()))),
            tag(Token::Kw("get"))
                .map(|(_, s)| ParsedField::PduType(SnmpPduType::Get, (s.start, s.len()))),
            tag(Token::Kw("set"))
                .map(|(_, s)| ParsedField::PduType(SnmpPduType::Set, (s.start, s.len()))),
            tag(Token::Kw("response"))
                .map(|(_, s)| ParsedField::PduType(SnmpPduType::Response, (s.start, s.len()))),
            tag(Token::Kw("inform"))
                .map(|(_, s)| ParsedField::PduType(SnmpPduType::Inform, (s.start, s.len()))),
            tag(Token::Kw("getnext"))
                .map(|(_, s)| ParsedField::PduType(SnmpPduType::GetNext, (s.start, s.len()))),
            tag(Token::Kw("getbulk"))
                .map(|(_, s)| ParsedField::PduType(SnmpPduType::GetBulk, (s.start, s.len()))),
            tag(Token::Kw("report"))
                .map(|(_, s)| ParsedField::PduType(SnmpPduType::Report, (s.start, s.len()))),
        )),
    ))
    .parse_next(input)
}
