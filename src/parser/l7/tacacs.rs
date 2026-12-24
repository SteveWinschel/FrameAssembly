//! Terminal Access Controller Access-Control System Plus (TACACS+) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 8907 `tacacs` authentication,
//! authorization, and accounting frames in FrameAssembly `.frasm` specifications. It recognizes
//! the `tacacs` protocol keyword, session types (`authen`, `author`, `acct` bare or after `type`),
//! session identifiers (`sessionid`), sequence numbers (`seq`), header flags (`flags`), user
//! principals (`user`), and payload data strings (`data`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u8, parse_u32, parse_u64, tag};

/// Parses a TACACS+ protocol declaration or session field.
pub(crate) fn parse_tacacs_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("tacacs"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Tacacs, (s.start, s.len()))),
            (
                tag(Token::Kw("type")),
                alt((
                    tag(Token::Kw("authen")).value("AUTHEN"),
                    tag(Token::Kw("author")).value("AUTHOR"),
                    tag(Token::Kw("acct")).value("ACCT"),
                    parse_str_val,
                )),
            )
                .map(|((_, s), v)| {
                    ParsedField::L7StringField("TACACS_TYPE", v, (s.start, s.end - s.start))
                }),
            tag(Token::Kw("authen")).map(|(_, s)| {
                ParsedField::L7StringField("TACACS_TYPE", "AUTHEN", (s.start, s.len()))
            }),
            tag(Token::Kw("author")).map(|(_, s)| {
                ParsedField::L7StringField("TACACS_TYPE", "AUTHOR", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Kw("acct")).map(|(_, s)| {
                ParsedField::L7StringField("TACACS_TYPE", "ACCT", (s.start, s.len()))
            }),
            (tag(Token::Kw("seq")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("TACACS_SEQ", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("flags")), cut_err(parse_u8))
                .map(|((_, s), v)| ParsedField::FlagsByte(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("sessionid")), cut_err(parse_u64)).map(|((_, s), v)| {
                ParsedField::L7U64Field("SESSION_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("data")), parse_str_val).map(|((_, s), v)| {
                ParsedField::L7StringField("DATA", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("user")), parse_str_val)
                .map(|((_, s), v)| ParsedField::User(v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
