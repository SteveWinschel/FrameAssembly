//! ZigBee Encapsulation Protocol v2 (ZEPv2) Layer 7 winnow parser combinators.
//!
//! This module parses `zep` frame declarations targeting UDP port `17754`, recognizing the
//! Type 2 `ack` acknowledgment flag alongside radio telemetry and IEEE 802.15.4 capture header
//! modifiers (`channel`, `deviceid`, `lqi`, `seqnum`, `panid`) into protocol-scoped
//! [`ParsedField`] entries within a single bounded `alt` combinator.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u8, parse_u16, parse_u32, tag};

/// Parses a `zep` protocol declaration, `ack` flag, or IEEE 802.15.4 capture header field.
pub(crate) fn parse_zep_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("zep"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Zep, (s.start, s.end - s.start))),
        tag(Token::Kw("ack"))
            .map(|(_, s)| ParsedField::L7Flag("ZEP_ACK", (s.start, s.end - s.start))),
        (tag(Token::Kw("channel")), cut_err(parse_u8)).map(|((_, s), v)| {
            ParsedField::L7U32Field("ZEP_CHANNEL", u32::from(v), (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("deviceid")), cut_err(parse_u16)).map(|((_, s), v)| {
            ParsedField::L7U32Field("ZEP_DEVICE_ID", u32::from(v), (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("lqi")), cut_err(parse_u8)).map(|((_, s), v)| {
            ParsedField::L7U32Field("ZEP_LQI", u32::from(v), (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("seqnum")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("ZEP_SEQ_NUM", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("panid")), cut_err(parse_u16)).map(|((_, s), v)| {
            ParsedField::L7U32Field("ZEP_PAN_ID", u32::from(v), (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
