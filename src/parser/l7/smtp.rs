//! Simple Mail Transfer Protocol (SMTP) Layer 7 electronic mail field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 5321 `smtp` mail submission and
//! relay exchanges in FrameAssembly `.frasm` specifications. It recognizes the `smtp` protocol
//! keyword, shorthand command verbs (`ehlo`, `helo`, `mailfrom`, `rcptto`, `data`, `quit` with
//! optional inline string parameters), explicit `cmd` and `param` attributes, 3-digit server status
//! codes (`code`), reply strings (`reply`), and message `body` content.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{
    ParsedField, Stream, parse_any_str, parse_raw_string_lit, parse_str_val, parse_u32, tag,
};

/// Parses an SMTP protocol declaration or mail exchange field.
pub(crate) fn parse_smtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("smtp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Smtp, (s.start, s.len()))),
            (tag(Token::Kw("ehlo")), parse_raw_string_lit).map(|((_, s), v)| {
                ParsedField::L7StringField("EHLO_PARAM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("helo")), parse_raw_string_lit).map(|((_, s), v)| {
                ParsedField::L7StringField("HELO_PARAM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("mailfrom")), parse_raw_string_lit).map(|((_, s), v)| {
                ParsedField::L7StringField("MAIL_FROM_PARAM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("rcptto")), parse_raw_string_lit).map(|((_, s), v)| {
                ParsedField::L7StringField("RCPT_TO_PARAM", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            tag(Token::Kw("ehlo"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "EHLO", (s.start, s.len()))),
            tag(Token::Kw("helo"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "HELO", (s.start, s.len()))),
            tag(Token::Kw("mailfrom"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "MAIL FROM", (s.start, s.len()))),
            tag(Token::Kw("rcptto"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "RCPT TO", (s.start, s.len()))),
            tag(Token::Kw("data"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "DATA", (s.start, s.len()))),
            tag(Token::Kw("quit"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "QUIT", (s.start, s.len()))),
        )),
        alt((
            (tag(Token::Kw("cmd")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("CMD", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("param")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("PARAM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("code")), parse_u32)
                .map(|((_, s), v)| ParsedField::L7U32Field("CODE", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("reply")), parse_str_val).map(|((_, s), v)| {
                ParsedField::L7StringField("REPLY", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("body")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("BODY", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
