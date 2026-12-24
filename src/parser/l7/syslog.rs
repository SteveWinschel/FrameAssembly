//! Syslog (RFC 5424 and RFC 3164) Layer 7 event logging protocol field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 5424 structured `syslog` event
//! messages in FrameAssembly `.frasm` specifications. It recognizes the `syslog` protocol keyword,
//! facility codes (`facility`), severity levels (`severity`), explicit priority values (`pri`),
//! originating hostnames (`hostname`), application names (`app`), process identifiers (`procid`),
//! message type identifiers (`msgid`), and log message strings (`msg`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses a Syslog protocol declaration or RFC 5424 header field.
pub(crate) fn parse_syslog_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("syslog"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Syslog, (s.start, s.len()))),
            (tag(Token::Kw("facility")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("FACILITY", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("severity")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SEVERITY", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("pri")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("PRI", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("hostname")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("HOSTNAME", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("app")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("APP", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("procid")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("PROCID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("msgid")), parse_str_val).map(|((_, s), v)| {
                ParsedField::L7StringField("MSGID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("msg")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("MSG", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
