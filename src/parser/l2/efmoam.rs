//! IEEE 802.3ah Ethernet in the First Mile OAM (`efmoam`) Layer 2 field parser.
//!
//! Implements the `winnow` parser combinator for IEEE 802.3 Clause 57 Slow Protocols Ethernet
//! OAM (`efmoam`) frames in FrameAssembly `.frasm` specifications. Recognizes the `efmoam`
//! protocol keyword, OAMPDU opcode shorthands (`info`, `event`, `varreq`, `varresp`, `loopback`),
//! 16-bit status `flags`, and configuration `revision` modifiers.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses an EFM OAM (`efmoam`) protocol declaration or OAMPDU modifier.
pub(crate) fn parse_efmoam_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Efmoam)
            .map(|(_, s)| ParsedField::Protocol(Protocol::Efmoam, (s.start, s.len()))),
        tag(Token::Info)
            .map(|(_, s)| ParsedField::L7StringField("EFMOAM_CODE", "info", (s.start, s.len()))),
        tag(Token::Event)
            .map(|(_, s)| ParsedField::L7StringField("EFMOAM_CODE", "event", (s.start, s.len()))),
        tag(Token::VarReq)
            .map(|(_, s)| ParsedField::L7StringField("EFMOAM_CODE", "varreq", (s.start, s.len()))),
        tag(Token::VarResp)
            .map(|(_, s)| ParsedField::L7StringField("EFMOAM_CODE", "varresp", (s.start, s.len()))),
        tag(Token::Loopback).map(|(_, s)| {
            ParsedField::L7StringField("EFMOAM_CODE", "loopback", (s.start, s.len()))
        }),
        (tag(Token::Flags), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("EFMOAM_FLAGS", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Revision), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("EFMOAM_REVISION", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
