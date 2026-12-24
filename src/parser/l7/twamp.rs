//! Two-Way Active Measurement Protocol (`twamp`, RFC 5357) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 5357 `twamp` TWAMP-Test (UDP
//! port `862`) and TWAMP-Control (TCP port `862` via `transport tcp`) packets in FrameAssembly
//! `.frasm` specifications. It recognizes the `twamp` protocol keyword, TWAMP-Test and
//! TWAMP-Control message type keywords (`sender`, `reflector`, `greeting`, `setupresponse`,
//! `serverstart`, `requestsession`, `acceptsession`, `startsessions`, `startack`, `stopsessions`,
//! `stamp`, or `msgtype`), `seqnum`, `timestamp`, `errorestimate`, `senderttl`, `mode`, `count`,
//! `status`, `port`, `padding`, `ssid`, `tlvtype`, `tlvflags`, and `tlvvalue` attributes for
//! RFC 5357 TWAMP and RFC 8762 / RFC 8972 STAMP.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{
    ParsedField, Stream, parse_any_str, parse_hex_bytes, parse_u32, parse_u64, tag,
};

/// Parses a TWAMP protocol declaration or TWAMP-Test / TWAMP-Control field.
pub(crate) fn parse_twamp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("twamp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Twamp, (s.start, s.len()))),
            tag(Token::Kw("sender"))
                .map(|(_, s)| ParsedField::L7StringField("MSG_TYPE", "SENDER", (s.start, s.len()))),
            tag(Token::Kw("reflector")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "REFLECTOR", (s.start, s.len()))
            }),
            tag(Token::Kw("greeting")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "GREETING", (s.start, s.len()))
            }),
            tag(Token::Kw("setupresponse")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "SETUPRESPONSE", (s.start, s.len()))
            }),
            tag(Token::Kw("serverstart")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "SERVERSTART", (s.start, s.len()))
            }),
            tag(Token::Kw("requestsession")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "REQUESTSESSION", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Kw("acceptsession")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "ACCEPTSESSION", (s.start, s.len()))
            }),
            tag(Token::Kw("startsessions")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "STARTSESSIONS", (s.start, s.len()))
            }),
            tag(Token::Kw("startack")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "STARTACK", (s.start, s.len()))
            }),
            tag(Token::Kw("stopsessions")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "STOPSESSIONS", (s.start, s.len()))
            }),
            (tag(Token::Kw("msgtype")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("MSG_TYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("seqnum")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SEQ_NUM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("timestamp")), cut_err(parse_u64)).map(|((_, s), v)| {
                ParsedField::L7U64Field("TWAMP_TIMESTAMP", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("errorestimate")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("ERROR_ESTIMATE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("senderttl")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SENDER_TTL", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("mode")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("TWAMP_MODE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("count")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("TWAMP_COUNT", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("status")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("STATUS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("port")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("PORT", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("padding")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("PADDING", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            tag(Token::Kw("stamp"))
                .map(|(_, s)| ParsedField::L7Flag("TWAMP_STAMP", (s.start, s.len()))),
            (tag(Token::Kw("ssid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("TWAMP_SSID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("tlvtype")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("TWAMP_TLV_TYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("tlvflags")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("TWAMP_TLV_FLAGS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("tlvvalue")), cut_err(parse_hex_bytes)).map(|((_, s), v)| {
                ParsedField::L7BytesField("TWAMP_TLV_VALUE", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
