//! Internet Content Adaptation Protocol (`icap`, RFC 3507) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 3507 `icap` requests and
//! responses over TCP port `1344` in FrameAssembly `.frasm` specifications. It recognizes the
//! `icap` protocol keyword, ICAP methods and response flags (`options`, `reqmod`, `respmod`,
//! `response`), numeric response `status` codes, target `uri` strings, `service` path tokens,
//! and response `istag` version strings.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u32, tag};

/// Parses an ICAP protocol declaration or RFC 3507 ICAP request/response field.
pub(crate) fn parse_icap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("icap"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Icap, (s.start, s.len()))),
            tag(Token::Kw("options")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "options", (s.start, s.len()))
            }),
            tag(Token::Kw("reqmod"))
                .map(|(_, s)| ParsedField::L7StringField("MSG_TYPE", "reqmod", (s.start, s.len()))),
            tag(Token::Kw("respmod")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "respmod", (s.start, s.len()))
            }),
            tag(Token::Kw("response")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "response", (s.start, s.len()))
            }),
        )),
        alt((
            (tag(Token::Kw("status")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("STATUS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("uri")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("URI", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("service")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("SERVICE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("istag")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("ICAP_ISTAG", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
