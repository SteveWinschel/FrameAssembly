//! Agent Extensibility Protocol (`agentx`, RFC 2741) Layer 7 field parser.
//!
//! Implements the `winnow` parser combinator for RFC 2741 SNMP Agent Extensibility (`agentx`)
//! packets over TCP or UDP port `705` in FrameAssembly `.frasm` specifications. Parses the
//! `agentx` protocol keyword alongside PDU type shorthands (`open`, `close`, `register`,
//! `notify`, `ping`, `response`), 32-bit identifiers (`sessionid`, `transid`, `pktid`), and
//! Object Identifiers (`oid`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses an unquoted dotted OID token (`Token::OidStr` or 4-arc `Token::IpAddress`) or quoted string.
fn parse_agentx_oid<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<&'a str> {
    let oid_lit = |inp: &mut Stream<'i, 'a>| -> PResult<&'a str> {
        winnow::token::any
            .verify_map(|(t, _, _): (Token<'a>, _, _)| match t {
                Token::OidStr(s) | Token::IpAddress(s) => Some(s),
                _ => None,
            })
            .parse_next(inp)
    };
    alt((oid_lit, parse_str_val)).parse_next(input)
}

/// Parses an AgentX (`agentx`) protocol declaration or PDU header/OID modifier.
pub(crate) fn parse_agentx_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("agentx"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Agentx, (s.start, s.len()))),
            tag(Token::Kw("open")).map(|(_, s)| {
                ParsedField::L7StringField("AGENTX_PDUTYPE", "open", (s.start, s.len()))
            }),
            tag(Token::Kw("close")).map(|(_, s)| {
                ParsedField::L7StringField("AGENTX_PDUTYPE", "close", (s.start, s.len()))
            }),
            tag(Token::Kw("register")).map(|(_, s)| {
                ParsedField::L7StringField("AGENTX_PDUTYPE", "register", (s.start, s.len()))
            }),
            tag(Token::Kw("notify")).map(|(_, s)| {
                ParsedField::L7StringField("AGENTX_PDUTYPE", "notify", (s.start, s.len()))
            }),
            tag(Token::Kw("ping")).map(|(_, s)| {
                ParsedField::L7StringField("AGENTX_PDUTYPE", "ping", (s.start, s.len()))
            }),
            tag(Token::Kw("response")).map(|(_, s)| {
                ParsedField::L7StringField("AGENTX_PDUTYPE", "response", (s.start, s.len()))
            }),
        )),
        alt((
            (tag(Token::Kw("sessionid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AGENTX_SESSIONID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("transid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AGENTX_TRANSID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("pktid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AGENTX_PKTID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("oid")), cut_err(parse_agentx_oid)).map(|((_, s), v)| {
                ParsedField::L7StringField("AGENTX_OID", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
