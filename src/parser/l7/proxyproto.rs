//! HAProxy PROXY Protocol (v1 and v2) Layer 7 winnow parser combinators.
//!
//! This module parses `proxyproto` frame declarations, version and command flags (`v1`, `v2`,
//! `local`), and proxied endpoint tuple modifiers (`clientip`, `serverip`, `clientport`,
//! `serverport`) into protocol-scoped [`ParsedField`] entries within a bounded 8-arm `alt`
//! combinator using `cut_err` once each parameter tag matches.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_u16, tag};

/// Parses a `proxyproto` protocol declaration, version/command flag, or endpoint tuple field.
pub(crate) fn parse_proxyproto_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("proxyproto"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Proxyproto, (s.start, s.end - s.start))),
        tag(Token::Kw("v1"))
            .map(|(_, s)| ParsedField::L7Flag("PROXYPROTO_V1", (s.start, s.end - s.start))),
        tag(Token::Kw("v2"))
            .map(|(_, s)| ParsedField::L7Flag("PROXYPROTO_V2", (s.start, s.end - s.start))),
        tag(Token::Kw("local"))
            .map(|(_, s)| ParsedField::L7Flag("PROXYPROTO_LOCAL", (s.start, s.end - s.start))),
        (tag(Token::Kw("clientip")), cut_err(parse_ip)).map(|((_, s), v)| {
            ParsedField::L7IpField("PROXYPROTO_CLIENT_IP", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("serverip")), cut_err(parse_ip)).map(|((_, s), v)| {
            ParsedField::L7IpField("PROXYPROTO_SERVER_IP", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("clientport")), cut_err(parse_u16)).map(|((_, s), v)| {
            ParsedField::L7U32Field(
                "PROXYPROTO_CLIENT_PORT",
                u32::from(v),
                (s.start, s.end - s.start),
            )
        }),
        (tag(Token::Kw("serverport")), cut_err(parse_u16)).map(|((_, s), v)| {
            ParsedField::L7U32Field(
                "PROXYPROTO_SERVER_PORT",
                u32::from(v),
                (s.start, s.end - s.start),
            )
        }),
    ))
    .parse_next(input)
}
