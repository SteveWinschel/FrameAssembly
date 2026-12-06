//! Secure Reliable Transport (SRT) Layer 7 winnow parser combinators.
//!
//! This module parses `srt` frame declarations for UDP port `4200`, recognizing control and
//! media data packet flags (`handshake`, `data`, `ack`, `nak`, `keepalive`, `shutdown`)
//! alongside numeric socket/timing fields (`sockid`, `seqnum`, `ts`) and HSv5 `streamid`
//! extensions into protocol-scoped [`ParsedField`] entries across two bounded `alt` helpers.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses primary `srt` protocol token and packet type flags (`<= 8` `alt` arms).
fn parse_srt_flags<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Srt)
            .map(|(_, s)| ParsedField::Protocol(Protocol::Srt, (s.start, s.end - s.start))),
        tag(Token::Handshake)
            .map(|(_, s)| ParsedField::L7Flag("SRT_HANDSHAKE", (s.start, s.end - s.start))),
        tag(Token::Data).map(|(_, s)| ParsedField::L7Flag("SRT_DATA", (s.start, s.end - s.start))),
        tag(Token::Ack).map(|(_, s)| ParsedField::L7Flag("SRT_ACK", (s.start, s.end - s.start))),
        tag(Token::Nak).map(|(_, s)| ParsedField::L7Flag("SRT_NAK", (s.start, s.end - s.start))),
        tag(Token::Keepalive)
            .map(|(_, s)| ParsedField::L7Flag("SRT_KEEPALIVE", (s.start, s.end - s.start))),
        tag(Token::Shutdown)
            .map(|(_, s)| ParsedField::L7Flag("SRT_SHUTDOWN", (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}

/// Parses SRT socket, sequence number, timestamp, and HSv5 StreamID modifiers.
fn parse_srt_params<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        (tag(Token::SockId), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("SRT_SOCK_ID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::SeqNum), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("SRT_SEQ_NUM", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Ts), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("SRT_TS", v, (s.start, s.end - s.start))),
        (tag(Token::StreamId), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("SRT_STREAM_ID", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}

/// Parses an `srt` protocol declaration or streaming transport field.
pub(crate) fn parse_srt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((parse_srt_flags, parse_srt_params)).parse_next(input)
}
