//! Path Computation Element Communication Protocol (RFC 5440 / 8231 / 8664) parser combinator.
//!
//! This module implements the `winnow` parser combinator for PCEP (`pcep`, TCP port `4189`)
//! statements in `.frasm` specifications. It handles the dual role of `keepalive`—dispatching
//! bare `keepalive` as the PCEP Keepalive message type while parsing `keepalive <u8>` as the
//! OPEN object timer value—alongside `sid`, `deadtimer`, and all stateful/stateless message types.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses a `keepalive` token either as a PCEP Keepalive PDU type or a numeric OPEN timer field.
fn parse_pcep_keepalive<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let (_, s) = tag(Token::Keepalive).parse_next(input)?;
    if matches!(input.first(), Some((Token::Number(_), _, _))) {
        let v = cut_err(parse_u32).parse_next(input)?;
        Ok(ParsedField::L7U32Field(
            "PCEP_KEEPALIVE",
            v,
            (s.start, s.len()),
        ))
    } else {
        Ok(ParsedField::L7StringField(
            "PCEP_TYPE",
            "keepalive",
            (s.start, s.len()),
        ))
    }
}

/// Parses a PCEP (RFC 5440/8231/8664) protocol declaration or message modifier field.
pub(crate) fn parse_pcep_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Pcep)
                .map(|(_, s)| ParsedField::Protocol(Protocol::Pcep, (s.start, s.len()))),
            tag(Token::Open)
                .map(|(_, s)| ParsedField::L7StringField("PCEP_TYPE", "open", (s.start, s.len()))),
            parse_pcep_keepalive,
            tag(Token::Pcreq).map(|(_, s)| {
                ParsedField::L7StringField("PCEP_TYPE", "pcreq", (s.start, s.len()))
            }),
            tag(Token::Pcrep).map(|(_, s)| {
                ParsedField::L7StringField("PCEP_TYPE", "pcrep", (s.start, s.len()))
            }),
            tag(Token::Pcinitiate).map(|(_, s)| {
                ParsedField::L7StringField("PCEP_TYPE", "pcinitiate", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Pcupd).map(|(_, s)| {
                ParsedField::L7StringField("PCEP_TYPE", "pcupd", (s.start, s.len()))
            }),
            tag(Token::Pcrpt).map(|(_, s)| {
                ParsedField::L7StringField("PCEP_TYPE", "pcrpt", (s.start, s.len()))
            }),
            tag(Token::Close).map(|(_, s)| {
                ParsedField::L7StringField("PCEP_TYPE", "close", (s.start, s.len()))
            }),
            (tag(Token::Sid), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("PCEP_SID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Deadtimer), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("PCEP_DEADTIMER", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
