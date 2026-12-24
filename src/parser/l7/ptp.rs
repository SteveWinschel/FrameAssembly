//! Precision Time Protocol (IEEE 1588 PTPv2) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for IEEE 1588 Precision Time Protocol
//! (`ptp`) packets in FrameAssembly `.frasm` specifications. It recognizes the `ptp` protocol
//! keyword, explicit message types (`msgtype`), shorthand message flags (`sync`, `delayreq`,
//! `followup`, `delayresp`, `announce`), PTP domain numbers (`domain`), sequence identifiers
//! (`seqid`), and 8-byte grandmaster/port clock identities (`clockid`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u32, tag};

/// Parses a PTP protocol declaration or timestamp field.
pub(crate) fn parse_ptp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("ptp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Ptp, (s.start, s.len()))),
            (tag(Token::Kw("msgtype")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("MSG_TYPE", v, (s.start, s.end - s.start))
            }),
            tag(Token::Kw("sync")).map(|(_, s)| ParsedField::L7Flag("SYNC", (s.start, s.len()))),
            tag(Token::Kw("delayreq"))
                .map(|(_, s)| ParsedField::L7Flag("DELAY_REQ", (s.start, s.len()))),
            tag(Token::Kw("followup"))
                .map(|(_, s)| ParsedField::L7Flag("FOLLOW_UP", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("delayresp"))
                .map(|(_, s)| ParsedField::L7Flag("DELAY_RESP", (s.start, s.len()))),
            tag(Token::Kw("announce"))
                .map(|(_, s)| ParsedField::L7Flag("ANNOUNCE", (s.start, s.len()))),
            (tag(Token::Kw("domain")), parse_u32).map(|((_, s), v)| {
                ParsedField::L7U32Field("DOMAIN", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("seqid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SEQ_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("clockid")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("CLOCK_ID", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
