//! MTP3 User Adaptation Layer (M3UA, RFC 4666) Layer 7 winnow parser combinators.
//!
//! This module parses `m3ua` frame declarations, ASPSM/ASPTM/Transfer message type flags
//! (`aspup`, `aspupack`, `aspactive`, `aspactiveack`, `beat`, `beatack`, `data`), and RFC 4666
//! integer parameter modifiers (`routingctx`, `opc`, `dpc`) over SCTP port `2905` (PPID `3`) into
//! protocol-scoped [`ParsedField`] entries using bounded `alt` tuples and `cut_err` diagnostics.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses primary `m3ua` protocol token and message-type flags (`<= 8` `alt` arms).
fn parse_m3ua_flags<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("m3ua"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::M3ua, (s.start, s.end - s.start))),
        tag(Token::Kw("aspup"))
            .map(|(_, s)| ParsedField::L7Flag("M3UA_ASP_UP", (s.start, s.end - s.start))),
        tag(Token::Kw("aspupack"))
            .map(|(_, s)| ParsedField::L7Flag("M3UA_ASP_UP_ACK", (s.start, s.end - s.start))),
        tag(Token::Kw("aspactive"))
            .map(|(_, s)| ParsedField::L7Flag("M3UA_ASP_ACTIVE", (s.start, s.end - s.start))),
        tag(Token::Kw("aspactiveack"))
            .map(|(_, s)| ParsedField::L7Flag("M3UA_ASP_ACTIVE_ACK", (s.start, s.end - s.start))),
        tag(Token::Kw("beat"))
            .map(|(_, s)| ParsedField::L7Flag("M3UA_BEAT", (s.start, s.end - s.start))),
        tag(Token::Kw("beatack"))
            .map(|(_, s)| ParsedField::L7Flag("M3UA_BEAT_ACK", (s.start, s.end - s.start))),
        tag(Token::Kw("data"))
            .map(|(_, s)| ParsedField::L7Flag("M3UA_DATA", (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}

/// Parses M3UA parameter value modifiers (`routingctx`, `opc`, `dpc`).
fn parse_m3ua_params<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        (tag(Token::Kw("routingctx")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("M3UA_ROUTING_CTX", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("opc")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("M3UA_OPC", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("dpc")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("M3UA_DPC", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}

/// Parses an `m3ua` protocol declaration or SIGTRAN signaling parameter field.
pub(crate) fn parse_m3ua_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((parse_m3ua_flags, parse_m3ua_params)).parse_next(input)
}
