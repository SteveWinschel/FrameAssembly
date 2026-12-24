//! Hypertext Transfer Protocol Version 2 (HTTP/2) Layer 7 multiplexed frame field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 9113 `http2` binary framing in
//! FrameAssembly `.frasm` specifications. It recognizes the `http2` protocol keyword, connection
//! preface flags (`preface`), frame type flags (`settings`, `headers`, `data`, `windowupdate`,
//! `ping`, `goaway`), and 31-bit HTTP/2 stream identifiers (`streamid`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses an HTTP/2 protocol declaration or frame field.
pub(crate) fn parse_http2_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("http2"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Http2, (s.start, s.len()))),
        tag(Token::Kw("preface")).map(|(_, s)| ParsedField::L7Flag("PREFACE", (s.start, s.len()))),
        tag(Token::Kw("settings"))
            .map(|(_, s)| ParsedField::L7Flag("SETTINGS", (s.start, s.len()))),
        tag(Token::Kw("headers")).map(|(_, s)| ParsedField::L7Flag("HEADERS", (s.start, s.len()))),
        tag(Token::Kw("data")).map(|(_, s)| ParsedField::L7Flag("DATA", (s.start, s.len()))),
        tag(Token::Kw("windowupdate"))
            .map(|(_, s)| ParsedField::L7Flag("WINDOW_UPDATE", (s.start, s.len()))),
        tag(Token::Kw("ping")).map(|(_, s)| ParsedField::L7Flag("PING", (s.start, s.len()))),
        tag(Token::Kw("goaway")).map(|(_, s)| ParsedField::L7Flag("GOAWAY", (s.start, s.len()))),
        (tag(Token::Kw("streamid")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("STREAM_ID", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
