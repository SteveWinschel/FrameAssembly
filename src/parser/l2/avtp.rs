//! IEEE 1722 Audio Video Transport Protocol (`avtp`) parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for IEEE 1722 Audio Video Transport
//! Protocol (`avtp`, EtherType `0x22F0`) statements in `.frasm` specifications. It recognizes the
//! `avtp` protocol keyword, AVTP subtype selectors (`aaf`, `iec61883`, `cvf`, `ntcf`, `tscfa`,
//! `maap`), 64-bit `streamid`, 8-bit `seqnum`, and 32-bit `avtptime` presentation timestamps.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, parse_u64, tag};

/// Parses an IEEE 1722 AVTP protocol declaration or stream/control header modifier field.
pub(crate) fn parse_avtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("avtp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Avtp, (s.start, s.len()))),
            tag(Token::Kw("aaf"))
                .map(|(_, s)| ParsedField::L7StringField("AVTP_TYPE", "aaf", (s.start, s.len()))),
            tag(Token::Kw("iec61883")).map(|(_, s)| {
                ParsedField::L7StringField("AVTP_TYPE", "iec61883", (s.start, s.len()))
            }),
            tag(Token::Kw("cvf"))
                .map(|(_, s)| ParsedField::L7StringField("AVTP_TYPE", "cvf", (s.start, s.len()))),
            tag(Token::Kw("ntcf"))
                .map(|(_, s)| ParsedField::L7StringField("AVTP_TYPE", "ntcf", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("tscfa"))
                .map(|(_, s)| ParsedField::L7StringField("AVTP_TYPE", "tscfa", (s.start, s.len()))),
            tag(Token::Kw("maap"))
                .map(|(_, s)| ParsedField::L7StringField("AVTP_TYPE", "maap", (s.start, s.len()))),
            (tag(Token::Kw("streamid")), cut_err(parse_u64)).map(|((_, s), v)| {
                ParsedField::L7U64Field("AVTP_STREAMID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("seqnum")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AVTP_SEQNUM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("avtptime")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AVTP_AVTPTIME", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
