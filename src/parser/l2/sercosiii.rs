//! SERCOS III Industrial Ethernet (`sercosiii`, IEC 61158-4-16) parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for SERCOS III V1.1 (`sercosiii`,
//! EtherType `0x88CD`) statements in `.frasm` specifications. It recognizes the `sercosiii`
//! protocol keyword, telegram type selectors (`mst`, `mdt`, `at`), Communication Phase `phase`
//! (`0..=4`), and MST cycle counter `cyclecnt`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses a SERCOS III protocol declaration or MST header modifier field.
pub(crate) fn parse_sercosiii_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("sercosiii"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Sercosiii, (s.start, s.len()))),
        tag(Token::Kw("mst"))
            .map(|(_, s)| ParsedField::L7StringField("SERCOSIII_TYPE", "mst", (s.start, s.len()))),
        tag(Token::Kw("mdt"))
            .map(|(_, s)| ParsedField::L7StringField("SERCOSIII_TYPE", "mdt", (s.start, s.len()))),
        tag(Token::Kw("at"))
            .map(|(_, s)| ParsedField::L7StringField("SERCOSIII_TYPE", "at", (s.start, s.len()))),
        (tag(Token::Kw("phase")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("SERCOSIII_PHASE", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("cyclecnt")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("SERCOSIII_CYCLECNT", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
