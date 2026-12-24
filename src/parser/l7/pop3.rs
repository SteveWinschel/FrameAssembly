//! Post Office Protocol Version 3 (POP3) Layer 7 mail retrieval field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 1939 `pop3` mailbox commands and
//! server responses in FrameAssembly `.frasm` specifications. It recognizes the `pop3` protocol
//! keyword, client commands (`cmd`, e.g., `"USER"`, `"PASS"`, `"STAT"`, `"RETR"`, `"QUIT"`),
//! command arguments (`arg`), status indicator flags (`ok` for `+ok` and `err` for `-err`), and
//! server response lines (`response`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, tag};

/// Parses a POP3 protocol declaration or mailbox command field.
pub(crate) fn parse_pop3_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("pop3"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Pop3, (s.start, s.len()))),
        (tag(Token::Kw("cmd")), cut_err(parse_any_str))
            .map(|((_, s), v)| ParsedField::L7StringField("CMD", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("arg")), cut_err(parse_str_val))
            .map(|((_, s), v)| ParsedField::L7StringField("ARG", v, (s.start, s.end - s.start))),
        tag(Token::Kw("ok")).map(|(_, s)| ParsedField::L7Flag("OK", (s.start, s.len()))),
        tag(Token::Kw("err")).map(|(_, s)| ParsedField::L7Flag("ERR", (s.start, s.len()))),
        (tag(Token::Kw("response")), parse_str_val).map(|((_, s), v)| {
            ParsedField::L7StringField("RESPONSE", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
