//! Hypertext Transfer Protocol (HTTP/1.1) Layer 7 web protocol field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 9112 `http` request and response
//! messages in FrameAssembly `.frasm` specifications. It recognizes the `http` protocol keyword,
//! explicit `method` verbs and shorthand HTTP method tokens (`get`, `post`, `put`, `delete`,
//! `head`, `options`, `patch`), request targets (`uri`), protocol versions (`version`), header
//! shorthands (`hosthdr`, `useragent`, `contenttype`), arbitrary `header <k> <v>` pairs, status
//! codes (`status`), reason phrases (`reason`), and message bodies (`body`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u32, tag};

/// Parses an HTTP protocol declaration or request/response header field.
pub(crate) fn parse_http_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("http"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Http, (s.start, s.len()))),
            tag(Token::Kw("get"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "GET", (s.start, s.len()))),
            tag(Token::Kw("post"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "POST", (s.start, s.len()))),
            tag(Token::Kw("put"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "PUT", (s.start, s.len()))),
            tag(Token::Kw("delete"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "DELETE", (s.start, s.len()))),
            tag(Token::Kw("head"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "HEAD", (s.start, s.len()))),
            tag(Token::Kw("options"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "OPTIONS", (s.start, s.len()))),
            tag(Token::Kw("patch"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "PATCH", (s.start, s.len()))),
        )),
        alt((
            (tag(Token::Kw("method")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("METHOD", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("uri")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("URI", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("version")), parse_str_val).map(|((_, s), v)| {
                ParsedField::L7StringField("VERSION", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("hosthdr")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("HOST_HDR", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("useragent")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("USER_AGENT", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("contenttype")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("CONTENT_TYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("status")), parse_u32).map(|((_, s), v)| {
                ParsedField::L7U32Field("STATUS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("reason")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("REASON", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("body")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("BODY", v, (s.start, s.end - s.start))
            }),
            (
                tag(Token::Kw("header")),
                cut_err((parse_str_val, parse_str_val)),
            )
                .map(|((_, s), (k, v))| ParsedField::L7Header(k, v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
