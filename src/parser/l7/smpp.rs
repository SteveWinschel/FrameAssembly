//! Short Message Peer-to-Peer (SMPP v3.4) Layer 7 winnow parser combinators.
//!
//! This module parses `smpp` frame declarations targeting TCP port `2775`, including command
//! selector flags (`bindtransceiver`, `submitsm`, `deliversm`, `enquirelink`, `unbind`,
//! `response`), numeric header fields (`status`, `seqnum`), and COctet or short-message string
//! modifiers (`systemid`, `srcaddr`, `dstaddr`, `message`) into protocol-scoped [`ParsedField`]
//! entries using bounded `alt` checks and `cut_err` diagnostics.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses primary `smpp` protocol token and PDU command flags (`<= 8` `alt` arms).
fn parse_smpp_flags<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Smpp)
            .map(|(_, s)| ParsedField::Protocol(Protocol::Smpp, (s.start, s.end - s.start))),
        tag(Token::BindTransceiver)
            .map(|(_, s)| ParsedField::L7Flag("SMPP_BIND_TRANSCEIVER", (s.start, s.end - s.start))),
        tag(Token::SubmitSm)
            .map(|(_, s)| ParsedField::L7Flag("SMPP_SUBMIT_SM", (s.start, s.end - s.start))),
        tag(Token::DeliverSm)
            .map(|(_, s)| ParsedField::L7Flag("SMPP_DELIVER_SM", (s.start, s.end - s.start))),
        tag(Token::EnquireLink)
            .map(|(_, s)| ParsedField::L7Flag("SMPP_ENQUIRE_LINK", (s.start, s.end - s.start))),
        tag(Token::Unbind)
            .map(|(_, s)| ParsedField::L7Flag("SMPP_UNBIND", (s.start, s.end - s.start))),
        tag(Token::Response)
            .map(|(_, s)| ParsedField::L7Flag("SMPP_RESPONSE", (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}

/// Parses SMPP header numeric fields and COctet/short-message string modifiers (`<= 8` `alt` arms).
fn parse_smpp_params<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        (tag(Token::Status), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("SMPP_STATUS", v, (s.start, s.end - s.start))
        }),
        (tag(Token::SeqNum), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("SMPP_SEQ_NUM", v, (s.start, s.end - s.start))
        }),
        (tag(Token::SystemId), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("SMPP_SYSTEM_ID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::SrcAddr), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("SMPP_SRC_ADDR", v, (s.start, s.end - s.start))
        }),
        (tag(Token::DstAddr), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("SMPP_DST_ADDR", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Message), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("SMPP_MESSAGE", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}

/// Parses an `smpp` protocol declaration or SMS gateway field.
pub(crate) fn parse_smpp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((parse_smpp_flags, parse_smpp_params)).parse_next(input)
}
