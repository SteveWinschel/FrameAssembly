//! Cisco VLAN Trunking Protocol (`vtp`, LLC/SNAP PID `0x2003`) Layer 2 field parser.
//!
//! Implements the `winnow` parser combinator for Cisco VLAN Trunking Protocol (`vtp`) packets in
//! FrameAssembly `.frasm` specifications. Parses the `vtp` protocol keyword alongside message type
//! shorthands (`summaryadv`, `subsetadv`, `advreq`, `join`), management `domain` name strings,
//! and 32-bit configuration `revision` numbers.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses a VTP (`vtp`) protocol declaration or header modifier.
pub(crate) fn parse_vtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("vtp"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Vtp, (s.start, s.len()))),
        tag(Token::Kw("summaryadv"))
            .map(|(_, s)| ParsedField::L7StringField("VTP_CODE", "summaryadv", (s.start, s.len()))),
        tag(Token::Kw("subsetadv"))
            .map(|(_, s)| ParsedField::L7StringField("VTP_CODE", "subsetadv", (s.start, s.len()))),
        tag(Token::Kw("advreq"))
            .map(|(_, s)| ParsedField::L7StringField("VTP_CODE", "advreq", (s.start, s.len()))),
        tag(Token::Kw("join"))
            .map(|(_, s)| ParsedField::L7StringField("VTP_CODE", "join", (s.start, s.len()))),
        (tag(Token::Kw("domain")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("VTP_DOMAIN", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("revision")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("VTP_REVISION", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
