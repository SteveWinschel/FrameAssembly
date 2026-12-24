//! Online Certificate Status Protocol (OCSP, RFC 6960) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for `ocsp` statements in FrameAssembly
//! `.frasm` specifications. It recognizes the `ocsp` protocol keyword, explicit `request` and
//! `response` selectors, `certstatus` (`good`, `revoked`, or `unknown`), hex-encoded certificate
//! `serial` numbers, 20-byte hex-encoded `issuerkeyhash` SHA-1 digests, HTTP request `uri` paths,
//! and HTTP `hosthdr` values.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;
use winnow::token::any;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, tag};

/// Parses an OCSP `certstatus` value (`good`, `revoked`, or `unknown`).
fn parse_cert_status<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<&'a str> {
    parse_any_str
        .verify(|v: &&str| matches!(*v, "good" | "revoked" | "unknown"))
        .parse_next(input)
}

/// Parses a hex string value (quoted `"0a1b"`, unquoted ident `deadbeef`, or numeric/hex `0x01`).
fn parse_ocsp_hex<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<&'a str> {
    let raw = alt((
        parse_any_str,
        any.verify_map(|(t, _, _): (Token<'a>, _, _)| match t {
            Token::Number(s) => Some(s),
            _ => None,
        }),
    ))
    .parse_next(input)?;
    let hex = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if hex.is_empty()
        || !hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'-')
    {
        return Err(winnow::error::ErrMode::Backtrack(
            winnow::error::ContextError::new(),
        ));
    }
    Ok(raw)
}

/// Parses an OCSP protocol declaration or modifier field from a token stream.
pub(crate) fn parse_ocsp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("ocsp"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Ocsp, (s.start, s.len()))),
        tag(Token::Kw("request"))
            .map(|(_, s)| ParsedField::L7StringField("OCSP_KIND", "request", (s.start, s.len()))),
        tag(Token::Kw("response"))
            .map(|(_, s)| ParsedField::L7StringField("OCSP_KIND", "response", (s.start, s.len()))),
        (tag(Token::Kw("certstatus")), cut_err(parse_cert_status)).map(|((_, s), v)| {
            ParsedField::L7StringField("OCSP_CERT_STATUS", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("serial")), cut_err(parse_ocsp_hex)).map(|((_, s), v)| {
            ParsedField::L7StringField("OCSP_SERIAL", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("issuerkeyhash")), cut_err(parse_ocsp_hex)).map(|((_, s), v)| {
            ParsedField::L7StringField("OCSP_ISSUER_KEY_HASH", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("uri")), cut_err(parse_str_val))
            .map(|((_, s), v)| ParsedField::L7StringField("URI", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("hosthdr")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("HOST_HDR", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
