//! Transport Layer Security (TLS 1.2 and TLS 1.3) Layer 7 record and handshake field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 5246 and RFC 8446 `tls` record
//! and handshake messages in FrameAssembly `.frasm` specifications. It recognizes the `tls`
//! protocol keyword, record/handshake message flags (`clienthello`, `serverhello`,
//! `certificate`, `finished`, `appdata`, `alert`), TLS record and handshake versions
//! (`recordversion`, `handshakeversion`), Server Name Indication (`sni`), cipher suite IDs
//! (`ciphersuite`), and Application-Layer Protocol Negotiation strings (`alpn`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses a TLS protocol declaration or handshake/record field.
pub(crate) fn parse_tls_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("tls"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Tls, (s.start, s.len()))),
            tag(Token::Kw("clienthello"))
                .map(|(_, s)| ParsedField::L7Flag("CLIENT_HELLO", (s.start, s.len()))),
            tag(Token::Kw("serverhello"))
                .map(|(_, s)| ParsedField::L7Flag("SERVER_HELLO", (s.start, s.len()))),
            tag(Token::Kw("certificate"))
                .map(|(_, s)| ParsedField::L7Flag("CERTIFICATE", (s.start, s.len()))),
            tag(Token::Kw("finished"))
                .map(|(_, s)| ParsedField::L7Flag("FINISHED", (s.start, s.len()))),
            tag(Token::Kw("appdata"))
                .map(|(_, s)| ParsedField::L7Flag("APP_DATA", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("alert")).map(|(_, s)| ParsedField::L7Flag("ALERT", (s.start, s.len()))),
            (tag(Token::Kw("recordversion")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("RECORD_VERSION", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("handshakeversion")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("HANDSHAKE_VERSION", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("sni")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("SNI", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("ciphersuite")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CIPHERSUITE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("alpn")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("ALPN", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("keyshare")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("KEYSHARE", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
