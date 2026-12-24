//! Advanced Message Queuing Protocol (AMQP 0-9-1 and AMQP 1.0) Layer 7 broker field parser.
//!
//! This module implements the `winnow` parser combinator for `amqp` 0-9-1 and AMQP 1.0 message
//! broker frames in FrameAssembly `.frasm` specifications. It recognizes the `amqp` protocol
//! keyword, `version <u8>` selector (`1` for AMQP 1.0), frame type flags (`protocolheader`,
//! `connectionstart`, `channelopen`, `basicpublish`, `basicdeliver`, `heartbeat`), virtual
//! channel numbers (`channel`), broker exchange names (`exchange`), and message routing keys
//! (`routingkey`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u8, parse_u32, tag};

/// Parses an AMQP protocol declaration or message broker field.
pub(crate) fn parse_amqp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("amqp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Amqp, (s.start, s.len()))),
            (tag(Token::Kw("version")), cut_err(parse_u8)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AMQP_VERSION", u32::from(v), (s.start, s.end - s.start))
            }),
            tag(Token::Kw("protocolheader"))
                .map(|(_, s)| ParsedField::L7Flag("PROTOCOL_HEADER", (s.start, s.len()))),
            tag(Token::Kw("connectionstart"))
                .map(|(_, s)| ParsedField::L7Flag("CONNECTION_START", (s.start, s.len()))),
            tag(Token::Kw("channelopen"))
                .map(|(_, s)| ParsedField::L7Flag("CHANNEL_OPEN", (s.start, s.len()))),
            tag(Token::Kw("basicpublish"))
                .map(|(_, s)| ParsedField::L7Flag("BASIC_PUBLISH", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("basicdeliver"))
                .map(|(_, s)| ParsedField::L7Flag("BASIC_DELIVER", (s.start, s.len()))),
            tag(Token::Kw("heartbeat"))
                .map(|(_, s)| ParsedField::L7Flag("HEARTBEAT", (s.start, s.len()))),
            (tag(Token::Kw("channel")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CHANNEL", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("exchange")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("EXCHANGE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("routingkey")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("ROUTING_KEY", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
