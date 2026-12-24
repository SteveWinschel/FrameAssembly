//! MACsec Key Agreement (MKA, IEEE 802.1X-2010) Layer 2 field parser.
//!
//! Implements the `winnow` parser combinator for IEEE 802.1X-2010 MACsec Key Agreement (`mka`)
//! EAPOL-MKA protocol frames in FrameAssembly `.frasm` specifications. Parses the `mka` protocol
//! keyword alongside Key Server Priority (`prio`), Connectivity Association Key Name (`ckn`),
//! Actor Member Identifier (`mi`), and Actor Message Number (`mn`) modifiers into typed AST
//! build fields.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_hex_bytes, parse_u32, tag};

/// Parses an MKA (`mka`) protocol declaration or MKPDU field modifier.
pub(crate) fn parse_mka_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("mka"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Mka, (s.start, s.len()))),
        (tag(Token::Kw("prio")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("MKA_PRIO", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("ckn")), cut_err(parse_hex_bytes))
            .map(|((_, s), v)| ParsedField::L7BytesField("MKA_CKN", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("mi")), cut_err(parse_hex_bytes))
            .map(|((_, s), v)| ParsedField::L7BytesField("MKA_MI", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("mn")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("MKA_MN", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
