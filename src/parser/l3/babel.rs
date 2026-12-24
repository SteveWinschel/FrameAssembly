//! Babel Routing Protocol (RFC 8966) parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for Babel (`babel`, UDP port `6696`)
//! statements in `.frasm` specifications. It recognizes the `babel` protocol keyword, TLV packet
//! types (`hello`, `ihu`, `update`, `routereq`, `seqnoreq`), sequence number `seqno`, centisecond
//! `interval`, route `metric`, target `prefix`, and prefix length `plen`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_u32, tag};

/// Parses a Babel (RFC 8966) protocol declaration or TLV modifier field.
pub(crate) fn parse_babel_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("babel"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Babel, (s.start, s.len()))),
            tag(Token::Kw("hello")).map(|(_, s)| {
                ParsedField::L7StringField("BABEL_TYPE", "hello", (s.start, s.len()))
            }),
            tag(Token::Kw("ihu"))
                .map(|(_, s)| ParsedField::L7StringField("BABEL_TYPE", "ihu", (s.start, s.len()))),
            tag(Token::Kw("update")).map(|(_, s)| {
                ParsedField::L7StringField("BABEL_TYPE", "update", (s.start, s.len()))
            }),
            tag(Token::Kw("routereq")).map(|(_, s)| {
                ParsedField::L7StringField("BABEL_TYPE", "routereq", (s.start, s.len()))
            }),
            tag(Token::Kw("seqnoreq")).map(|(_, s)| {
                ParsedField::L7StringField("BABEL_TYPE", "seqnoreq", (s.start, s.len()))
            }),
        )),
        alt((
            (tag(Token::Kw("seqno")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("BABEL_SEQNO", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("interval")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("BABEL_INTERVAL", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("metric")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("BABEL_METRIC", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("prefix")), cut_err(parse_ip))
                .map(|((_, s), v)| ParsedField::L7IpField("BABEL_PREFIX", v, (s.start, s.len()))),
            (tag(Token::Kw("plen")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("BABEL_PLEN", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
