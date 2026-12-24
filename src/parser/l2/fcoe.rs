//! Fibre Channel over Ethernet (FCoE, T11 FC-BB-5) Layer 2 field parser.
//!
//! Implements the `winnow` parser combinator for Fibre Channel over Ethernet (`fcoe`) frames
//! in FrameAssembly `.frasm` specifications. Parses the `fcoe` protocol keyword alongside FCoE
//! Start-of-Frame (`sof`), End-of-Frame (`eof`), 24-bit Fibre Channel Destination ID (`did`) and
//! Source ID (`sid`), and 16-bit Originator Exchange ID (`oxid`) modifiers.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses an FCoE (`fcoe`) protocol declaration or Fibre Channel header modifier.
pub(crate) fn parse_fcoe_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("fcoe"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Fcoe, (s.start, s.len()))),
        (tag(Token::Kw("sof")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("FCOE_SOF", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("eof")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("FCOE_EOF", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("did")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("FCOE_DID", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("sid")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("FCOE_SID", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("oxid")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("FCOE_OXID", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
