//! Internet Message Access Protocol (IMAP4rev1) Layer 7 mailbox access field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 3501 `imap` client commands and
//! server responses in FrameAssembly `.frasm` specifications. It recognizes the `imap` protocol
//! keyword, command correlation tags (`tag`, e.g., `"A001"` or `"*"`), command verbs (`cmd`),
//! command arguments (`arg`), completion status strings (`status`, e.g., `"OK"`, `"NO"`, `"BAD"`),
//! and server response text (`response`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, tag};

/// Parses an IMAP protocol declaration or mailbox field.
pub(crate) fn parse_imap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("imap"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Imap, (s.start, s.len()))),
        (tag(Token::Kw("tag")), parse_str_val)
            .map(|((_, s), v)| ParsedField::TagVal(None, Some(v), (s.start, s.end - s.start))),
        (tag(Token::Kw("cmd")), cut_err(parse_any_str))
            .map(|((_, s), v)| ParsedField::L7StringField("CMD", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("arg")), cut_err(parse_str_val))
            .map(|((_, s), v)| ParsedField::L7StringField("ARG", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("status")), parse_any_str)
            .map(|((_, s), v)| ParsedField::L7StringField("STATUS", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("response")), parse_str_val).map(|((_, s), v)| {
            ParsedField::L7StringField("RESPONSE", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
