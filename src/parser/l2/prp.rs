//! Parallel Redundancy Protocol (`prp`, IEC 62439-3) Supervision parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for IEC 62439-3 Chapter 4 Parallel
//! Redundancy Protocol (`prp`, EtherType `0x88FB`) Supervision statements in `.frasm`
//! specifications. It recognizes the `prp` protocol keyword, Supervision mode selectors
//! (`duplicateaccept` and `duplicatediscard`), 16-bit sequence number `seqnum`, and TLV 1
//! source hardware address `macaddress`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_mac, parse_u32, tag};

/// Parses an IEC 62439-3 PRP protocol declaration or Supervision modifier field.
pub(crate) fn parse_prp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("prp"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Prp, (s.start, s.len()))),
        tag(Token::Kw("duplicateaccept")).map(|(_, s)| {
            ParsedField::L7StringField("PRP_TYPE", "duplicateaccept", (s.start, s.len()))
        }),
        tag(Token::Kw("duplicatediscard")).map(|(_, s)| {
            ParsedField::L7StringField("PRP_TYPE", "duplicatediscard", (s.start, s.len()))
        }),
        (tag(Token::Kw("seqnum")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("PRP_SEQNUM", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("macaddress")), cut_err(parse_mac)).map(|((_, s), v)| {
            ParsedField::L7MacField("PRP_MACADDRESS", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
