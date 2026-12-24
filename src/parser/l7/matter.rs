//! Matter Smart Home Protocol (Unencrypted Secure Channel / MRP) winnow parser combinators.
//!
//! This module parses `matter` frame declarations targeting UDP and TCP port `5540`, recognizing
//! Secure Channel and MRP opcode flags (`pbkdfparamreq`, `pbkdfparamresp`, `pasepake1`,
//! `mrpack`) alongside header modifiers (`exchangeid`, `msgcounter`, `srcnodeid`) into
//! protocol-scoped [`ParsedField`] entries within a bounded 8-arm `alt` combinator.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u16, parse_u32, parse_u64, tag};

/// Parses a `matter` protocol declaration, opcode selector flag, or MRP framing parameter.
pub(crate) fn parse_matter_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("matter"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Matter, (s.start, s.end - s.start))),
        tag(Token::Kw("pbkdfparamreq")).map(|(_, s)| {
            ParsedField::L7Flag("MATTER_PBKDF_PARAM_REQ", (s.start, s.end - s.start))
        }),
        tag(Token::Kw("pbkdfparamresp")).map(|(_, s)| {
            ParsedField::L7Flag("MATTER_PBKDF_PARAM_RESP", (s.start, s.end - s.start))
        }),
        tag(Token::Kw("pasepake1"))
            .map(|(_, s)| ParsedField::L7Flag("MATTER_PASE_PAKE1", (s.start, s.end - s.start))),
        tag(Token::Kw("mrpack"))
            .map(|(_, s)| ParsedField::L7Flag("MATTER_MRP_ACK", (s.start, s.end - s.start))),
        (tag(Token::Kw("exchangeid")), cut_err(parse_u16)).map(|((_, s), v)| {
            ParsedField::L7U32Field(
                "MATTER_EXCHANGE_ID",
                u32::from(v),
                (s.start, s.end - s.start),
            )
        }),
        (tag(Token::Kw("msgcounter")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("MATTER_MSG_COUNTER", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("srcnodeid")), cut_err(parse_u64)).map(|((_, s), v)| {
            ParsedField::L7U64Field("MATTER_SRC_NODE_ID", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
