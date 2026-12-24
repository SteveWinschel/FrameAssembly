//! Kerberos v5 (RFC 4120) Layer 7 network authentication protocol field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 4120 `kerberos` Key Distribution
//! Center (`KDC`) exchanges in FrameAssembly `.frasm` specifications. It recognizes the `kerberos`
//! protocol keyword, ASN.1 message type flags (`asreq`, `asrep`, `tgsreq`, `tgsrep`,
//! `krberror`), Kerberos realms (`realm`), client principal names (`cname`), service principal
//! names (`sname`), and encryption type identifiers (`etype`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_i32, parse_str_val, tag};

/// Parses a Kerberos protocol declaration or ticket field.
pub(crate) fn parse_kerberos_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("kerberos"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Kerberos, (s.start, s.len()))),
            tag(Token::Kw("asreq")).map(|(_, s)| ParsedField::L7Flag("AS_REQ", (s.start, s.len()))),
            tag(Token::Kw("asrep")).map(|(_, s)| ParsedField::L7Flag("AS_REP", (s.start, s.len()))),
            tag(Token::Kw("tgsreq"))
                .map(|(_, s)| ParsedField::L7Flag("TGS_REQ", (s.start, s.len()))),
            tag(Token::Kw("tgsrep"))
                .map(|(_, s)| ParsedField::L7Flag("TGS_REP", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("krberror"))
                .map(|(_, s)| ParsedField::L7Flag("KRB_ERROR", (s.start, s.len()))),
            (tag(Token::Kw("realm")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("REALM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("cname")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("CNAME", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("sname")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("SNAME", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("etype")), cut_err(parse_i32))
                .map(|((_, s), v)| ParsedField::L7I32Field("ETYPE", v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
