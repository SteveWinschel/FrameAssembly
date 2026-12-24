//! NT LAN Manager Authentication over HTTP (`ntlm`) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for MS-NLMP / RFC 4559 HTTP-wrapped
//! NTLM authentication (`ntlm`) messages in FrameAssembly `.frasm` specifications. It recognizes
//! the `ntlm` protocol keyword, NTLMSSP stage flags (`negotiate`, `challenge`, `authenticate`),
//! explicit `msgtype`, NetBIOS `domain`, authenticated `user`, client/server `workstation`, 8-byte
//! Type 2 server challenge `nonce`, NTLMSSP `flags`, and HTTP carrier fields (`method`, `uri`,
//! `hosthdr`, `status`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u16, parse_u32, tag};

/// Parses an NTLM-over-HTTP protocol declaration or authentication modifier field.
pub(crate) fn parse_ntlm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("ntlm"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Ntlm, (s.start, s.len()))),
            tag(Token::Kw("negotiate")).map(|(_, s)| {
                ParsedField::L7StringField("NTLM_MSG_TYPE", "NEGOTIATE", (s.start, s.len()))
            }),
            tag(Token::Kw("challenge")).map(|(_, s)| {
                ParsedField::L7StringField("NTLM_MSG_TYPE", "CHALLENGE", (s.start, s.len()))
            }),
            tag(Token::Kw("authenticate")).map(|(_, s)| {
                ParsedField::L7StringField("NTLM_MSG_TYPE", "AUTHENTICATE", (s.start, s.len()))
            }),
            (tag(Token::Kw("msgtype")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("NTLM_MSG_TYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("domain")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("NTLM_DOMAIN", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("user")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("NTLM_USER", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("workstation")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("NTLM_WORKSTATION", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("nonce")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("NTLM_NONCE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("flags")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("NTLM_FLAGS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("method")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("NTLM_METHOD", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("uri")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("NTLM_URI", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("hosthdr")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("NTLM_HOST_HDR", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("status")), cut_err(parse_u16)).map(|((_, s), v)| {
                ParsedField::L7U32Field("NTLM_STATUS", u32::from(v), (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
