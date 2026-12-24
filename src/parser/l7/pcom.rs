//! Unitronics PCOM/TCP (`pcom`) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for Unitronics PCOM/TCP frames over
//! TCP port `20256` in FrameAssembly `.frasm` specifications. It recognizes the `pcom` protocol
//! keyword, mode selectors (`ascii`, `binary`), the 16-bit transaction identifier (`transid`),
//! the PLC unit address (`unitid`), and the PCOM ASCII or Binary `command` operand.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u32, tag};

/// Parses a Unitronics PCOM/TCP protocol declaration, mode selector, or command/address field.
pub(crate) fn parse_pcom_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("pcom"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Pcom, (s.start, s.len()))),
        tag(Token::Kw("ascii"))
            .map(|(_, s)| ParsedField::L7StringField("PCOM_MODE", "ascii", (s.start, s.len()))),
        tag(Token::Kw("binary"))
            .map(|(_, s)| ParsedField::L7StringField("PCOM_MODE", "binary", (s.start, s.len()))),
        (tag(Token::Kw("transid")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("PCOM_TRANS_ID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("unitid")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("PCOM_UNIT_ID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("command")), cut_err(parse_any_str)).map(|((_, s), v)| {
            ParsedField::L7StringField("PCOM_COMMAND", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
