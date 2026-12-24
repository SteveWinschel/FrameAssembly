//! MySQL Client/Server Wire Protocol Layer 7 database field parser.
//!
//! This module implements the `winnow` parser combinator for `mysql` connection handshakes,
//! authentication packets, SQL command queries, and server result packets in FrameAssembly `.frasm`
//! specifications. It recognizes the `mysql` protocol keyword, packet type flags (`greeting`,
//! `login`, `query`, `ok`, `err`, `eof`), SQL query strings (`sql`), server version banners
//! (`serverversion`), login usernames (`user`), database schemas (`db`), and numeric error codes
//! (`errcode`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses a MySQL protocol declaration or query/handshake field.
pub(crate) fn parse_mysql_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("mysql"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Mysql, (s.start, s.len()))),
            tag(Token::Kw("greeting"))
                .map(|(_, s)| ParsedField::L7Flag("GREETING", (s.start, s.len()))),
            tag(Token::Kw("login")).map(|(_, s)| ParsedField::L7Flag("LOGIN", (s.start, s.len()))),
            tag(Token::Kw("query")).map(|(_, s)| ParsedField::L7Flag("QUERY", (s.start, s.len()))),
            (tag(Token::Kw("sql")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("SQL", v, (s.start, s.end - s.start))
            }),
            tag(Token::Kw("ok")).map(|(_, s)| ParsedField::L7Flag("OK", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("err")).map(|(_, s)| ParsedField::L7Flag("ERR", (s.start, s.len()))),
            tag(Token::Kw("eof")).map(|(_, s)| ParsedField::L7Flag("EOF", (s.start, s.len()))),
            (tag(Token::Kw("user")), parse_str_val)
                .map(|((_, s), v)| ParsedField::User(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("serverversion")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("SERVER_VERSION", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("db")), cut_err(parse_str_val))
                .map(|((_, s), v)| ParsedField::L7StringField("DB", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("errcode")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("ERRCODE", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
