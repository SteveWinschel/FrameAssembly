//! Web Services Dynamic Discovery (WS-Discovery OASIS 1.1) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for OASIS WS-Discovery (`wsdiscovery`)
//! SOAP-over-UDP discovery datagrams in FrameAssembly `.frasm` specifications. It recognizes the
//! `wsdiscovery` protocol keyword, action shorthands (`probe`, `hello`, `msgtype`), WS-Addressing
//! `MessageID` (`msgid`) and endpoint reference addresses (`addr`), device `types`, `scopes`, and
//! service transport URLs (`xaddrs`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, tag};

/// Parses a WS-Discovery protocol declaration or SOAP discovery field.
pub(crate) fn parse_wsdiscovery_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("wsdiscovery"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Wsdiscovery, (s.start, s.len()))),
            tag(Token::Kw("probe"))
                .map(|(_, s)| ParsedField::L7StringField("MSG_TYPE", "probe", (s.start, s.len()))),
            tag(Token::Kw("hello"))
                .map(|(_, s)| ParsedField::L7StringField("MSG_TYPE", "hello", (s.start, s.len()))),
            (tag(Token::Kw("msgtype")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("MSG_TYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("msgid")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("MSGID", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("types")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("TYPES", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("scopes")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("SCOPES", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("xaddrs")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("XADDRS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("addr")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("WSD_ADDR", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
