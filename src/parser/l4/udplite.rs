//! Layer 4 parser combinators for Lightweight User Datagram Protocol (`udplite`, RFC 3828).
//!
//! Parses standalone `udplite` protocol declarations and the `coverage <u16>` modifier controlling
//! the Checksum Coverage header field (`0` for full-packet coverage or `>= 8` bytes for partial
//! checksum coverage; invalid `1..=7` values are diagnosed in semantic validation). Shared L4 fields
//! (`srcport`, `dstport`, `badchecksum`, `payload`, `hexpayload`) are handled by universal combinators.

use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::fields::ParsedField;
use crate::parser::{PResult, Stream, parse_u16, tag};

/// Parses a single UDP-Lite keyword or `coverage <u16>` field modifier.
pub(crate) fn parse_udplite_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("udplite"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Udplite, (s.start, s.len()))),
        (tag(Token::Kw("coverage")), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::UdpliteCoverage(v, (s.start, s.len()))),
    ))
    .parse_next(input)
}
