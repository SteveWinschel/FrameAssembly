//! Control And Provisioning of Wireless Access Points (CAPWAP, RFC 5415) parser combinator.
//!
//! This module implements the `winnow` parser combinator for CAPWAP (`capwap`, UDP `5246`/`5247`)
//! statements in `.frasm` specifications. It recognizes control message keywords (`discoveryreq`,
//! `discoveryresp`, `joinreq`, `joinresp`, `echoreq`, `echoresp`), the `data` tunnel channel flag,
//! numeric `msgtype`, 8-bit `seqnum`, and WTP Name element `wtpname`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses a CAPWAP (RFC 5415) protocol declaration or control/data modifier field.
pub(crate) fn parse_capwap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Capwap)
                .map(|(_, s)| ParsedField::Protocol(Protocol::Capwap, (s.start, s.len()))),
            tag(Token::Discoveryreq).map(|(_, s)| {
                ParsedField::L7StringField("CAPWAP_TYPE", "discoveryreq", (s.start, s.len()))
            }),
            tag(Token::Discoveryresp).map(|(_, s)| {
                ParsedField::L7StringField("CAPWAP_TYPE", "discoveryresp", (s.start, s.len()))
            }),
            tag(Token::Joinreq).map(|(_, s)| {
                ParsedField::L7StringField("CAPWAP_TYPE", "joinreq", (s.start, s.len()))
            }),
            tag(Token::Joinresp).map(|(_, s)| {
                ParsedField::L7StringField("CAPWAP_TYPE", "joinresp", (s.start, s.len()))
            }),
            tag(Token::EchoReq).map(|(_, s)| {
                ParsedField::L7StringField("CAPWAP_TYPE", "echoreq", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Echoresp).map(|(_, s)| {
                ParsedField::L7StringField("CAPWAP_TYPE", "echoresp", (s.start, s.len()))
            }),
            tag(Token::Data).map(|(_, s)| ParsedField::L7Flag("CAPWAP_DATA", (s.start, s.len()))),
            (tag(Token::MsgType), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CAPWAP_MSGTYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::SeqNum), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CAPWAP_SEQNUM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Wtpname), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("CAPWAP_WTPNAME", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
