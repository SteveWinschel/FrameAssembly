//! Ethernet POWERLINK (`epl`, EPSG DS 301) parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for EPSG DS 301 Ethernet POWERLINK
//! (`epl`, EtherType `0x88AB`) statements in `.frasm` specifications. It recognizes the `epl`
//! protocol keyword, POWERLINK message type discriminators (`soc`, `preq`, `pres`, `soa`,
//! `asnd`), and 8-bit destination and source node identifier overrides (`dstnode`, `srcnode`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses an Ethernet POWERLINK protocol declaration or frame modifier field.
pub(crate) fn parse_epl_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("epl"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Epl, (s.start, s.len()))),
        tag(Token::Kw("soc"))
            .map(|(_, s)| ParsedField::L7StringField("EPL_TYPE", "soc", (s.start, s.len()))),
        tag(Token::Kw("preq"))
            .map(|(_, s)| ParsedField::L7StringField("EPL_TYPE", "preq", (s.start, s.len()))),
        tag(Token::Kw("pres"))
            .map(|(_, s)| ParsedField::L7StringField("EPL_TYPE", "pres", (s.start, s.len()))),
        tag(Token::Kw("soa"))
            .map(|(_, s)| ParsedField::L7StringField("EPL_TYPE", "soa", (s.start, s.len()))),
        tag(Token::Kw("asnd"))
            .map(|(_, s)| ParsedField::L7StringField("EPL_TYPE", "asnd", (s.start, s.len()))),
        (tag(Token::Kw("dstnode")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("EPL_DSTNODE", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("srcnode")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("EPL_SRCNODE", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
