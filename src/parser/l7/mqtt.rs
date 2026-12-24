//! Message Queuing Telemetry Transport (MQTT v3.1.1) Layer 7 IoT protocol field parser.
//!
//! This module implements the `winnow` parser combinator for OASIS `mqtt` v3.1.1 publish/subscribe
//! control packets in FrameAssembly `.frasm` specifications. It recognizes the `mqtt` protocol
//! keyword, control packet types (`connect`, `connack`, `publish`, `puback`, `subscribe`,
//! `suback`, `pingreq`, `pingresp`, `disconnect` or explicit `pkttype`), client identifiers
//! (`clientid`), topic strings (`topic`), QoS levels (`qos`), `retain` flags, packet IDs
//! (`pktid`), `keepalive` timers, and `returncode` values.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err, opt};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u32, tag};

/// Parses an MQTT protocol declaration or publish/subscribe field.
pub(crate) fn parse_mqtt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("mqtt"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Mqtt, (s.start, s.len()))),
            tag(Token::Kw("connect")).map(|(_, s)| {
                ParsedField::L7StringField("PKT_TYPE", "CONNECT", (s.start, s.len()))
            }),
            tag(Token::Kw("connack")).map(|(_, s)| {
                ParsedField::L7StringField("PKT_TYPE", "CONNACK", (s.start, s.len()))
            }),
            tag(Token::Kw("publish")).map(|(_, s)| {
                ParsedField::L7StringField("PKT_TYPE", "PUBLISH", (s.start, s.len()))
            }),
            tag(Token::Kw("puback"))
                .map(|(_, s)| ParsedField::L7StringField("PKT_TYPE", "PUBACK", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("subscribe")).map(|(_, s)| {
                ParsedField::L7StringField("PKT_TYPE", "SUBSCRIBE", (s.start, s.len()))
            }),
            tag(Token::Kw("suback"))
                .map(|(_, s)| ParsedField::L7StringField("PKT_TYPE", "SUBACK", (s.start, s.len()))),
            tag(Token::Kw("pingreq")).map(|(_, s)| {
                ParsedField::L7StringField("PKT_TYPE", "PINGREQ", (s.start, s.len()))
            }),
            tag(Token::Kw("pingresp")).map(|(_, s)| {
                ParsedField::L7StringField("PKT_TYPE", "PINGRESP", (s.start, s.len()))
            }),
            tag(Token::Kw("disconnect")).map(|(_, s)| {
                ParsedField::L7StringField("PKT_TYPE", "DISCONNECT", (s.start, s.len()))
            }),
            (tag(Token::Kw("pkttype")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("PKT_TYPE", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("clientid")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("CLIENT_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("topic")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("TOPIC", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("qos")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("QOS", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("retain")), opt(parse_u32)).map(|((_, s), v)| {
                if v == Some(0) {
                    ParsedField::L7Flag("NO_RETAIN", (s.start, s.len()))
                } else {
                    ParsedField::L7Flag("RETAIN", (s.start, s.len()))
                }
            }),
            (tag(Token::Kw("pktid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("PKT_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("keepalive")), parse_u32).map(|((_, s), v)| {
                ParsedField::L7U32Field("KEEPALIVE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("returncode")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("RETURN_CODE", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
