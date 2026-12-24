//! Service Location Protocol v2 (SLP, RFC 2608) Layer 7 winnow parser combinators.
//!
//! This module parses `slp` frame declarations targeting UDP and TCP port `427`, recognizing
//! RFC 2608 function flags (`srvrqst`, `srvrply`, `srvreg`, `attrrqst`, `srvtyperqst`), 16-bit
//! transaction identifiers (`xid`), and directory locator strings (`srvtype`, `url`,
//! `scopelist`) into protocol-scoped [`ParsedField`] variants across two bounded `alt` combinators.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u16, tag};

/// Parses primary `slp` protocol token and SLPv2 function type flags (`<= 8` `alt` arms).
fn parse_slp_flags<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("slp"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Slp, (s.start, s.end - s.start))),
        tag(Token::Kw("srvrqst"))
            .map(|(_, s)| ParsedField::L7Flag("SLP_SRV_RQST", (s.start, s.end - s.start))),
        tag(Token::Kw("srvrply"))
            .map(|(_, s)| ParsedField::L7Flag("SLP_SRV_RPLY", (s.start, s.end - s.start))),
        tag(Token::Kw("srvreg"))
            .map(|(_, s)| ParsedField::L7Flag("SLP_SRV_REG", (s.start, s.end - s.start))),
        tag(Token::Kw("attrrqst"))
            .map(|(_, s)| ParsedField::L7Flag("SLP_ATTR_RQST", (s.start, s.end - s.start))),
        tag(Token::Kw("srvtyperqst"))
            .map(|(_, s)| ParsedField::L7Flag("SLP_SRV_TYPE_RQST", (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}

/// Parses SLP `xid` and string locator modifiers (`srvtype`, `url`, `scopelist`).
fn parse_slp_params<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        (tag(Token::Kw("xid")), cut_err(parse_u16)).map(|((_, s), v)| {
            ParsedField::L7U32Field("SLP_XID", u32::from(v), (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("srvtype")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("SLP_SRV_TYPE", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("url")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("SLP_URL", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("scopelist")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("SLP_SCOPE_LIST", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}

/// Parses an `slp` protocol declaration or RFC 2608 service discovery field.
pub(crate) fn parse_slp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((parse_slp_flags, parse_slp_params)).parse_next(input)
}
