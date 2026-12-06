//! Plan 9 File Protocol (9P2000 / 9P2000.L) Layer 7 winnow parser combinators.
//!
//! This module parses `p9` frame declarations, RPC type flags (`tversion`, `rversion`,
//! `tattach`, `rattach`, `twalk`, `rwalk`, `treaddir`), numeric fields (`tag`, `fid`, `msize`),
//! and string fields (`version`, `uname`) into protocol-scoped [`ParsedField`] entries, using
//! `parse_str_val` for `version <str>` dialects such as `"9P2000.L"`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u16, parse_u32, tag};

/// Parses primary `p9` protocol token and 9P message type flags (`<= 8` `alt` arms).
fn parse_p9_flags<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::P9)
            .map(|(_, s)| ParsedField::Protocol(Protocol::P9, (s.start, s.end - s.start))),
        tag(Token::Tversion)
            .map(|(_, s)| ParsedField::L7Flag("P9_TVERSION", (s.start, s.end - s.start))),
        tag(Token::Rversion)
            .map(|(_, s)| ParsedField::L7Flag("P9_RVERSION", (s.start, s.end - s.start))),
        tag(Token::Tattach)
            .map(|(_, s)| ParsedField::L7Flag("P9_TATTACH", (s.start, s.end - s.start))),
        tag(Token::Rattach)
            .map(|(_, s)| ParsedField::L7Flag("P9_RATTACH", (s.start, s.end - s.start))),
        tag(Token::Twalk).map(|(_, s)| ParsedField::L7Flag("P9_TWALK", (s.start, s.end - s.start))),
        tag(Token::Rwalk).map(|(_, s)| ParsedField::L7Flag("P9_RWALK", (s.start, s.end - s.start))),
        tag(Token::Treaddir)
            .map(|(_, s)| ParsedField::L7Flag("P9_TREADDIR", (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}

/// Parses `p9` tag, file identifier, msize, dialect version string, and user name fields.
fn parse_p9_params<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        (tag(Token::Tag), cut_err(parse_u16)).map(|((_, s), v)| {
            ParsedField::L7U32Field("P9_TAG", u32::from(v), (s.start, s.end - s.start))
        }),
        (tag(Token::Fid), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("P9_FID", v, (s.start, s.end - s.start))),
        (tag(Token::Msize), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("P9_MSIZE", v, (s.start, s.end - s.start))),
        (tag(Token::Version), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("P9_VERSION", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Uname), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("P9_UNAME", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}

/// Parses a `p9` protocol declaration or Plan 9 filesystem message field.
pub(crate) fn parse_p9_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((parse_p9_flags, parse_p9_params)).parse_next(input)
}
