//! Enhanced Interior Gateway Routing Protocol (RFC 7868) parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for EIGRP (`eigrp`, IP protocol `88`)
//! statements in `.frasm` specifications. It recognizes the `eigrp` keyword, PDU opcodes (`hello`,
//! `update`, `query`, `reply`, `ack`), autonomous system number `asnum`, sequence and
//! acknowledgment numbers (`seq`, `acknum`), metric weight `k1`, and `holdtime`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses an EIGRP (RFC 7868) protocol declaration or packet modifier field.
pub(crate) fn parse_eigrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("eigrp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Eigrp, (s.start, s.len()))),
            tag(Token::Kw("hello")).map(|(_, s)| {
                ParsedField::L7StringField("EIGRP_TYPE", "hello", (s.start, s.len()))
            }),
            tag(Token::Kw("update")).map(|(_, s)| {
                ParsedField::L7StringField("EIGRP_TYPE", "update", (s.start, s.len()))
            }),
            tag(Token::Kw("query")).map(|(_, s)| {
                ParsedField::L7StringField("EIGRP_TYPE", "query", (s.start, s.len()))
            }),
            tag(Token::Kw("reply")).map(|(_, s)| {
                ParsedField::L7StringField("EIGRP_TYPE", "reply", (s.start, s.len()))
            }),
            tag(Token::Kw("ack"))
                .map(|(_, s)| ParsedField::L7StringField("EIGRP_TYPE", "ack", (s.start, s.len()))),
        )),
        alt((
            (tag(Token::Kw("asnum")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("EIGRP_ASNUM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("seq")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("EIGRP_SEQ", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("acknum")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("EIGRP_ACKNUM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("k1")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("EIGRP_K1", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("holdtime")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("EIGRP_HOLDTIME", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
