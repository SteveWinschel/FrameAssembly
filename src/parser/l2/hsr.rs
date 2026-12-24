//! High-availability Seamless Redundancy (`hsr`, IEC 62439-3) parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for IEC 62439-3 Chapter 5
//! High-availability Seamless Redundancy (`hsr`, EtherType `0x892F`) statements in `.frasm`
//! specifications. It recognizes the `hsr` protocol keyword alongside the 4-bit HSR `pathid`
//! (`0..=15`), 16-bit sequence number `seqnum`, 3-bit Network ID `netid` (`0..=7`), and
//! encapsulated 16-bit `innerethertype` modifier.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses an IEC 62439-3 HSR protocol declaration or 6-byte HSR tag modifier field.
pub(crate) fn parse_hsr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("hsr"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Hsr, (s.start, s.len()))),
        (tag(Token::Kw("pathid")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("HSR_PATHID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("seqnum")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("HSR_SEQNUM", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("netid")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("HSR_NETID", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("innerethertype")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("HSR_INNERETHERTYPE", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
