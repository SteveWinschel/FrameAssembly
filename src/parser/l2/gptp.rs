//! Generalized Precision Time Protocol (`gptp`, IEEE 802.1AS) parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for IEEE 802.1AS Generalized Precision
//! Time Protocol (`gptp`, EtherType `0x88F7`) statements in `.frasm` specifications. It
//! recognizes the `gptp` protocol keyword, gPTP message types (`sync`, `followup`, `pdelayreq`,
//! `pdelayresp`, `announce`), 8-bit `domain`, 16-bit `seqid`, and 64-bit `clockid`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, parse_u64, tag};

/// Parses an IEEE 802.1AS gPTP protocol declaration or timing modifier field.
pub(crate) fn parse_gptp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("gptp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Gptp, (s.start, s.len()))),
            tag(Token::Kw("sync"))
                .map(|(_, s)| ParsedField::L7StringField("GPTP_TYPE", "sync", (s.start, s.len()))),
            tag(Token::Kw("followup")).map(|(_, s)| {
                ParsedField::L7StringField("GPTP_TYPE", "followup", (s.start, s.len()))
            }),
            tag(Token::Kw("pdelayreq")).map(|(_, s)| {
                ParsedField::L7StringField("GPTP_TYPE", "pdelayreq", (s.start, s.len()))
            }),
            tag(Token::Kw("pdelayresp")).map(|(_, s)| {
                ParsedField::L7StringField("GPTP_TYPE", "pdelayresp", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Kw("announce")).map(|(_, s)| {
                ParsedField::L7StringField("GPTP_TYPE", "announce", (s.start, s.len()))
            }),
            (tag(Token::Kw("domain")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("GPTP_DOMAIN", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("seqid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("GPTP_SEQID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("clockid")), cut_err(parse_u64)).map(|((_, s), v)| {
                ParsedField::L7U64Field("GPTP_CLOCKID", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
