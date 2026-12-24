//! Network Time Protocol (NTPv4) Layer 7 clock synchronization field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 5905 Network Time Protocol (`ntp`)
//! headers in FrameAssembly `.frasm` specifications. It recognizes the `ntp` protocol keyword, leap
//! indicators (`li`), protocol version numbers (`vn`), association modes (`mode`), clock stratum
//! levels (`stratum`), polling intervals (`poll`), clock precision (`precision`), reference clock
//! identifiers (`refid`), and 64-bit transmit timestamps (`txtimestamp`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_i8, parse_str_val, parse_u32, parse_u64, tag};

/// Parses an NTP protocol declaration or time synchronization field.
pub(crate) fn parse_ntp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("ntp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Ntp, (s.start, s.len()))),
            (tag(Token::Kw("li")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("LI", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("vn")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("VN", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("mode")), parse_u32)
                .map(|((_, s), v)| ParsedField::L7U32Field("MODE", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("stratum")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("STRATUM", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("poll")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("POLL", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("precision")), cut_err(parse_i8)).map(|((_, s), v)| {
                ParsedField::L7I32Field("PRECISION", i32::from(v), (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("refid")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("REFID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("txtimestamp")), cut_err(parse_u64)).map(|((_, s), v)| {
                ParsedField::L7U64Field("TX_TIMESTAMP", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
