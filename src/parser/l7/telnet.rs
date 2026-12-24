//! Telnet (RFC 854) Layer 7 interactive terminal and IAC option negotiation field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 854 `telnet` terminal streams and
//! Interpret As Command (`IAC`) option negotiations in FrameAssembly `.frasm` specifications. It
//! recognizes the `telnet` protocol keyword, option negotiation commands (`will`, `wont`, `do`,
//! `dont` with an optional `option` keyword before the option code), standalone `option` codes,
//! and terminal text data (`data`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err, opt};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses a Telnet protocol declaration or IAC option field.
pub(crate) fn parse_telnet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("telnet"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Telnet, (s.start, s.len()))),
        (
            tag(Token::Kw("will")),
            opt(tag(Token::Kw("option"))),
            cut_err(parse_u32),
        )
            .map(|((_, s), _, v)| ParsedField::L7U32Field("WILL", v, (s.start, s.end - s.start))),
        (
            tag(Token::Kw("wont")),
            opt(tag(Token::Kw("option"))),
            cut_err(parse_u32),
        )
            .map(|((_, s), _, v)| ParsedField::L7U32Field("WONT", v, (s.start, s.end - s.start))),
        (
            tag(Token::Kw("do")),
            opt(tag(Token::Kw("option"))),
            cut_err(parse_u32),
        )
            .map(|((_, s), _, v)| ParsedField::L7U32Field("DO", v, (s.start, s.end - s.start))),
        (
            tag(Token::Kw("dont")),
            opt(tag(Token::Kw("option"))),
            cut_err(parse_u32),
        )
            .map(|((_, s), _, v)| ParsedField::L7U32Field("DONT", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("option")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("OPTION", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("data")), parse_str_val)
            .map(|((_, s), v)| ParsedField::L7StringField("DATA", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
