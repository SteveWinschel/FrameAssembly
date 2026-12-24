//! Session Initiation Protocol (SIP) Layer 7 VoIP signaling field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 3261 `sip` multimedia session
//! signaling messages in FrameAssembly `.frasm` specifications. It recognizes the `sip` protocol
//! keyword, shorthand method tokens (`invite`, `ack`, `bye`, `cancel`, `register`, `options`),
//! explicit `method` strings, request `uri` targets, signaling headers (`from`, `to`, `callid`,
//! `cseq`, `via`, `contact`, `contenttype`, repeatable `header`), response `status` and `reason`,
//! and SDP `body` payloads.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u32, tag};

/// Parses a SIP protocol declaration or message header field.
pub(crate) fn parse_sip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("sip"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Sip, (s.start, s.len()))),
            tag(Token::Kw("invite"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "INVITE", (s.start, s.len()))),
            tag(Token::Kw("ack"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "ACK", (s.start, s.len()))),
            tag(Token::Kw("bye"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "BYE", (s.start, s.len()))),
            tag(Token::Kw("cancel"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "CANCEL", (s.start, s.len()))),
            tag(Token::Kw("register"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "REGISTER", (s.start, s.len()))),
            tag(Token::Kw("options"))
                .map(|(_, s)| ParsedField::L7StringField("METHOD", "OPTIONS", (s.start, s.len()))),
            (tag(Token::Kw("method")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("METHOD", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("uri")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("URI", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("from")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("FROM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("to")), cut_err(parse_str_val))
                .map(|((_, s), v)| ParsedField::L7StringField("TO", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("callid")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("CALL_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("cseq")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("CSEQ", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("via")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("VIA", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("contact")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("CONTACT", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("contenttype")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("CONTENT_TYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("status")), parse_u32).map(|((_, s), v)| {
                ParsedField::L7U32Field("STATUS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("reason")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("REASON", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("body")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("BODY", v, (s.start, s.end - s.start))
            }),
            (
                tag(Token::Kw("header")),
                cut_err((parse_str_val, parse_str_val)),
            )
                .map(|((_, s), (k, v))| ParsedField::L7Header(k, v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
