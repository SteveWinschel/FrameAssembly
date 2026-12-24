//! Media Redundancy Protocol (`mrp`, IEC 62439-2) parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for IEC 62439-2 / PROFINET Media
//! Redundancy Protocol (`mrp`, EtherType `0x88E3`) statements in `.frasm` specifications. It
//! recognizes the `mrp` protocol keyword, ring control TLV selectors (`test`, `topologychange`,
//! `linkdown`, `linkup`), redundancy manager priority (`prio`), source MAC (`sa`), `portrole`,
//! `ringstate`, and `MRP_Common` sequence identifier `seqid`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_mac, parse_u32, tag};

/// Parses an IEC 62439-2 MRP protocol declaration or ring control modifier field.
pub(crate) fn parse_mrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("mrp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Mrp, (s.start, s.len()))),
            tag(Token::Kw("test"))
                .map(|(_, s)| ParsedField::L7StringField("MRP_TYPE", "test", (s.start, s.len()))),
            tag(Token::Kw("topologychange")).map(|(_, s)| {
                ParsedField::L7StringField("MRP_TYPE", "topologychange", (s.start, s.len()))
            }),
            tag(Token::Kw("linkdown")).map(|(_, s)| {
                ParsedField::L7StringField("MRP_TYPE", "linkdown", (s.start, s.len()))
            }),
            tag(Token::Kw("linkup"))
                .map(|(_, s)| ParsedField::L7StringField("MRP_TYPE", "linkup", (s.start, s.len()))),
        )),
        alt((
            (tag(Token::Kw("prio")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("MRP_PRIO", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("sa")), cut_err(parse_mac)).map(|((_, s), v)| {
                ParsedField::L7MacField("MRP_SA", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("portrole")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("MRP_PORTROLE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("ringstate")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("MRP_RINGSTATE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("seqid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("MRP_SEQID", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
