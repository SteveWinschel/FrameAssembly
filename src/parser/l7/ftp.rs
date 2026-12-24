//! File Transfer Protocol (FTP) Layer 7 control channel field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 959 `ftp` control connection
//! commands and replies in FrameAssembly `.frasm` specifications. It recognizes the `ftp` protocol
//! keyword, client command verbs (`cmd`, e.g., `"USER"`, `"PASS"`, `"RETR"`, `"PASV"`), command
//! arguments (`arg`), 3-digit server status codes (`code`), and human-readable server reply text
//! (`reply`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u32, tag};

/// Parses an FTP protocol declaration or command/reply field.
pub(crate) fn parse_ftp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("ftp"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Ftp, (s.start, s.len()))),
        (tag(Token::Kw("cmd")), cut_err(parse_any_str))
            .map(|((_, s), v)| ParsedField::L7StringField("CMD", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("arg")), cut_err(parse_str_val))
            .map(|((_, s), v)| ParsedField::L7StringField("ARG", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("code")), parse_u32)
            .map(|((_, s), v)| ParsedField::L7U32Field("CODE", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("reply")), parse_str_val)
            .map(|((_, s), v)| ParsedField::L7StringField("REPLY", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
