//! Datagram Transport Layer Security (`dtls`, RFC 6347 / RFC 9147) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 6347 and RFC 9147 `dtls` record
//! and handshake messages in FrameAssembly `.frasm` specifications. It recognizes the `dtls`
//! protocol keyword, record/handshake message types (`clienthello`, `helloverifyrequest`,
//! `serverhello`, `certificate`, `finished`, `appdata`, `alert`), 16-bit `epoch`, 48-bit
//! `seqnum`, hexadecimal `cookie` bytes, Server Name Indication `sni`, 16-bit `ciphersuite`,
//! and Application-Layer Protocol Negotiation `alpn`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{
    ParsedField, Stream, parse_any_str, parse_hex_bytes, parse_u32, parse_u64, tag,
};

/// Parses a DTLS protocol declaration or record/handshake attribute field.
pub(crate) fn parse_dtls_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("dtls"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Dtls, (s.start, s.len()))),
            tag(Token::Kw("clienthello")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "clienthello", (s.start, s.len()))
            }),
            tag(Token::Kw("helloverifyrequest")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "helloverifyrequest", (s.start, s.len()))
            }),
            tag(Token::Kw("serverhello")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "serverhello", (s.start, s.len()))
            }),
            tag(Token::Kw("certificate")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "certificate", (s.start, s.len()))
            }),
            tag(Token::Kw("finished")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "finished", (s.start, s.len()))
            }),
            tag(Token::Kw("appdata")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "appdata", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Kw("alert"))
                .map(|(_, s)| ParsedField::L7StringField("MSG_TYPE", "alert", (s.start, s.len()))),
            (tag(Token::Kw("epoch")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("DTLS_EPOCH", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("seqnum")), cut_err(parse_u64)).map(|((_, s), v)| {
                ParsedField::L7U64Field("DTLS_SEQ_NUM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("cookie")), cut_err(parse_hex_bytes)).map(|((_, s), v)| {
                ParsedField::L7BytesField("DTLS_COOKIE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("sni")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("SNI", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("ciphersuite")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CIPHERSUITE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("alpn")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("ALPN", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
