//! IEEE 802.1CB FRER Redundancy Tag (`rtag`) parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for IEEE 802.1CB Frame Replication and
//! Elimination for Reliability Redundancy Tag (`rtag`, EtherType `0xF1C1`) statements in `.frasm`
//! specifications. It recognizes the `rtag` protocol keyword alongside the 16-bit sequence number
//! `seqnum` and 16-bit encapsulated `innerethertype` modifier.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses an IEEE 802.1CB R-TAG protocol declaration or tag modifier field.
pub(crate) fn parse_rtag_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("rtag"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Rtag, (s.start, s.len()))),
        (tag(Token::Kw("seqnum")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("RTAG_SEQNUM", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("innerethertype")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("RTAG_INNERETHERTYPE", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
