//! PostgreSQL v3.0 Wire Protocol Layer 7 database frontend/backend field parser.
//!
//! This module implements the `winnow` parser combinator for `postgres` startup packets, simple
//! query messages, authentication responses, and backend status frames in FrameAssembly `.frasm`
//! specifications. It recognizes the `postgres` protocol keyword, message type flags (`startup`,
//! `query`, `readyforquery`, `commandcomplete`, `errorresponse`, `authok`), SQL query strings
//! (`sql`), database role usernames (`user`), and target database names (`db`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, tag};

/// Parses a PostgreSQL protocol declaration or frontend/backend message field.
pub(crate) fn parse_postgres_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("postgres"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Postgres, (s.start, s.len()))),
            tag(Token::Kw("startup"))
                .map(|(_, s)| ParsedField::L7Flag("STARTUP", (s.start, s.len()))),
            tag(Token::Kw("query")).map(|(_, s)| ParsedField::L7Flag("QUERY", (s.start, s.len()))),
            (tag(Token::Kw("sql")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("SQL", v, (s.start, s.end - s.start))
            }),
            tag(Token::Kw("readyforquery"))
                .map(|(_, s)| ParsedField::L7Flag("READY_FOR_QUERY", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("commandcomplete"))
                .map(|(_, s)| ParsedField::L7Flag("COMMAND_COMPLETE", (s.start, s.len()))),
            tag(Token::Kw("errorresponse"))
                .map(|(_, s)| ParsedField::L7Flag("ERROR_RESPONSE", (s.start, s.len()))),
            tag(Token::Kw("authok"))
                .map(|(_, s)| ParsedField::L7Flag("AUTH_OK", (s.start, s.len()))),
            (tag(Token::Kw("user")), parse_str_val)
                .map(|((_, s), v)| ParsedField::User(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("db")), cut_err(parse_str_val))
                .map(|((_, s), v)| ParsedField::L7StringField("DB", v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
