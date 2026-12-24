//! WebSocket (RFC 6455) Layer 7 full-duplex framing protocol field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 6455 `websocket` data and control
//! frames in FrameAssembly `.frasm` specifications. It recognizes the `websocket` protocol keyword,
//! explicit `opcode` strings, shorthand opcode keywords (`text`, `binary`, `ping`, `pong`,
//! `close`), final fragment indicator bits (`finbit`), and 32-bit client masking keys
//! (`maskkey`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u32, tag};

/// Parses a WebSocket protocol declaration or framing field.
pub(crate) fn parse_websocket_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("websocket"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Websocket, (s.start, s.len()))),
        tag(Token::Kw("text"))
            .map(|(_, s)| ParsedField::L7StringField("OPCODE", "TEXT", (s.start, s.len()))),
        tag(Token::Kw("binary"))
            .map(|(_, s)| ParsedField::L7StringField("OPCODE", "BINARY", (s.start, s.len()))),
        tag(Token::Kw("ping"))
            .map(|(_, s)| ParsedField::L7StringField("OPCODE", "PING", (s.start, s.len()))),
        tag(Token::Kw("pong"))
            .map(|(_, s)| ParsedField::L7StringField("OPCODE", "PONG", (s.start, s.len()))),
        tag(Token::Kw("close"))
            .map(|(_, s)| ParsedField::L7StringField("OPCODE", "CLOSE", (s.start, s.len()))),
        (tag(Token::Kw("opcode")), cut_err(parse_any_str))
            .map(|((_, s), v)| ParsedField::L7StringField("OPCODE", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("finbit")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("FIN_BIT", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("maskkey")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("MASK_KEY", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
