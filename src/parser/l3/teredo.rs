//! Teredo IPv6-over-UDP Tunneling (RFC 4380) Layer 3 field parser.
//!
//! Implements the `winnow` parser combinator for RFC 4380 Teredo IPv6 tunneling (`teredo`)
//! packets carried over UDP port `3544` in FrameAssembly `.frasm` specifications. Parses the
//! `teredo` protocol keyword, optional `auth` and `origin` encapsulation flags, obfuscated
//! client endpoint overrides (`clientport`, `clientip`), and encapsulated `inneripv6` target
//! addresses.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_u32, tag};

/// Parses a Teredo (`teredo`) protocol declaration or tunnel header modifier.
pub(crate) fn parse_teredo_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("teredo"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Teredo, (s.start, s.len()))),
        tag(Token::Kw("auth")).map(|(_, s)| ParsedField::L7Flag("TEREDO_AUTH", (s.start, s.len()))),
        tag(Token::Kw("origin"))
            .map(|(_, s)| ParsedField::L7Flag("TEREDO_ORIGIN", (s.start, s.len()))),
        (tag(Token::Kw("clientport")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("TEREDO_CLIENTPORT", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("clientip")), cut_err(parse_ip)).map(|((_, s), v)| {
            ParsedField::L7IpField("TEREDO_CLIENTIP", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("inneripv6")), cut_err(parse_ip)).map(|((_, s), v)| {
            ParsedField::L7IpField("TEREDO_INNERIPV6", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
