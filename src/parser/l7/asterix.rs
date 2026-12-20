//! EUROCONTROL ASTERIX (`asterix`) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for EUROCONTROL ASTERIX surveillance data
//! blocks over UDP or TCP port `8600` in FrameAssembly `.frasm` specifications. It recognizes the
//! `asterix` protocol keyword, the 8-bit ASTERIX Category selector (`cat`), and the Data Source
//! Identifier octets (`sac` System Area Code and `sic` System Identification Code).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses an EUROCONTROL ASTERIX protocol declaration, category, SAC, or SIC modifier field.
pub(crate) fn parse_asterix_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Asterix)
            .map(|(_, s)| ParsedField::Protocol(Protocol::Asterix, (s.start, s.len()))),
        (tag(Token::Cat), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("ASTERIX_CAT", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Sac), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("ASTERIX_SAC", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Sic), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("ASTERIX_SIC", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
