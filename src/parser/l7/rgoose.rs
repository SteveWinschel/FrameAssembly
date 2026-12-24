//! IEC 61850-90-5 Routable GOOSE / Sampled Values (`rgoose`) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for IEC 61850-90-5 R-GOOSE and R-SV
//! frames over UDP port `102` in FrameAssembly `.frasm` specifications. It recognizes the `rgoose`
//! protocol keyword, the `sv` Routable Sampled Values toggle flag, `spduid`, GOOSE/SV dataset and
//! identifier fields (`gocbref`, `datset`, `goid`), and sequence counters (`stnum`, `sqnum`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u32, tag};

/// Parses an IEC 61850-90-5 Routable GOOSE / R-SV protocol declaration or modifier field.
pub(crate) fn parse_rgoose_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("rgoose"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Rgoose, (s.start, s.len()))),
        tag(Token::Kw("sv")).map(|(_, s)| ParsedField::L7Flag("RGOOSE_SV", (s.start, s.len()))),
        (tag(Token::Kw("spduid")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("RGOOSE_SPDU_ID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("gocbref")), cut_err(parse_any_str)).map(|((_, s), v)| {
            ParsedField::L7StringField("RGOOSE_GOCB_REF", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("datset")), cut_err(parse_any_str)).map(|((_, s), v)| {
            ParsedField::L7StringField("RGOOSE_DAT_SET", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("goid")), cut_err(parse_any_str)).map(|((_, s), v)| {
            ParsedField::L7StringField("RGOOSE_GO_ID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("stnum")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("RGOOSE_ST_NUM", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("sqnum")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("RGOOSE_SQ_NUM", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
