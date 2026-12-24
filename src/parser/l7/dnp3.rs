//! Distributed Network Protocol 3 (IEEE 1815 DNP3) Layer 7 SCADA protocol field parser.
//!
//! This module implements the `winnow` parser combinator for IEEE 1815 `dnp3` data link,
//! transport, and application layer frames in FrameAssembly `.frasm` specifications. It recognizes
//! the `dnp3` protocol keyword, explicit `func` strings, shorthand application function keywords
//! (`confirm`, `read`, `write`, `select`, `operate`, `directoperate`, `response`, `unsolicitedresponse`),
//! master/outstation addresses (`src`, `dst`), object `group` and `variation` numbers, and data
//! link `crc` overrides.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u32, tag};

/// Parses a DNP3 protocol declaration or supervisory control field.
pub(crate) fn parse_dnp3_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("dnp3"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Dnp3, (s.start, s.len()))),
            tag(Token::Kw("confirm"))
                .map(|(_, s)| ParsedField::L7StringField("FUNC", "CONFIRM", (s.start, s.len()))),
            tag(Token::Kw("read"))
                .map(|(_, s)| ParsedField::L7StringField("FUNC", "READ", (s.start, s.len()))),
            tag(Token::Kw("write"))
                .map(|(_, s)| ParsedField::L7StringField("FUNC", "WRITE", (s.start, s.len()))),
            tag(Token::Kw("select"))
                .map(|(_, s)| ParsedField::L7StringField("FUNC", "SELECT", (s.start, s.len()))),
            tag(Token::Kw("operate"))
                .map(|(_, s)| ParsedField::L7StringField("FUNC", "OPERATE", (s.start, s.len()))),
            tag(Token::Kw("directoperate")).map(|(_, s)| {
                ParsedField::L7StringField("FUNC", "DIRECT_OPERATE", (s.start, s.len()))
            }),
            tag(Token::Kw("unsolicitedresponse")).map(|(_, s)| {
                ParsedField::L7StringField("FUNC", "UNSOLICITED_RESPONSE", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Kw("response"))
                .map(|(_, s)| ParsedField::L7StringField("FUNC", "RESPONSE", (s.start, s.len()))),
            (tag(Token::Kw("func")), parse_any_str).map(|((_, s), v)| {
                ParsedField::L7StringField("FUNC", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("src")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("SRC", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("dst")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("DST", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("group")), parse_u32)
                .map(|((_, s), v)| ParsedField::L7U32Field("GROUP", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("variation")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("VARIATION", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("crc")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("CRC", v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
