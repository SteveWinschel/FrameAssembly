//! Zabbix Agent and Trapper monitoring protocol (`zabbix`) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for Zabbix `ZBXD\x01` monitoring traffic
//! over TCP ports `10050` (passive checks) and `10051` (active checks and trapper submissions)
//! in FrameAssembly `.frasm` specifications. It recognizes the `zabbix` protocol keyword,
//! message types (`request`, `response`, `activechecks`, `senderdata`), and item attributes
//! (`key`, `hostname`, `value`), enforcing `hostname` rather than top-level `host`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, tag};

/// Parses a Zabbix protocol declaration or Zabbix monitoring attribute field.
pub(crate) fn parse_zabbix_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Zabbix)
            .map(|(_, s)| ParsedField::Protocol(Protocol::Zabbix, (s.start, s.len()))),
        tag(Token::Request)
            .map(|(_, s)| ParsedField::L7StringField("MSG_TYPE", "request", (s.start, s.len()))),
        tag(Token::Response)
            .map(|(_, s)| ParsedField::L7StringField("MSG_TYPE", "response", (s.start, s.len()))),
        tag(Token::ActiveChecks).map(|(_, s)| {
            ParsedField::L7StringField("MSG_TYPE", "activechecks", (s.start, s.len()))
        }),
        tag(Token::SenderData).map(|(_, s)| {
            ParsedField::L7StringField("MSG_TYPE", "senderdata", (s.start, s.len()))
        }),
        (tag(Token::Key), cut_err(parse_any_str))
            .map(|((_, s), v)| ParsedField::L7StringField("KEY", v, (s.start, s.end - s.start))),
        (tag(Token::Hostname), cut_err(parse_any_str)).map(|((_, s), v)| {
            ParsedField::L7StringField("HOSTNAME", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Value), cut_err(parse_any_str))
            .map(|((_, s), v)| ParsedField::L7StringField("VALUE", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
