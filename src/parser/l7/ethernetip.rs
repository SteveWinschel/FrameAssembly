//! EtherNet/IP (Common Industrial Protocol over TCP/UDP) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for ODVA `ethernetip` encapsulation and
//! Common Industrial Protocol (`CIP`) frames in FrameAssembly `.frasm` specifications. It
//! recognizes the `ethernetip` protocol keyword, explicit `cmd` strings, shorthand encapsulation
//! commands (`nop`, `listidentity`, `listinterfaces`, `listservices`, `registersession`,
//! `unregistersession`, `sendrrdata`, `sendunitdata`), `status` codes, `sessionhandle` IDs,
//! 64-bit `context` values, and CIP object path attributes (`cipservice`, `cipclass`,
//! `cipinstance`, `cipattr`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u32, parse_u64, tag};

/// Parses an EtherNet/IP protocol declaration or CIP session field.
pub(crate) fn parse_ethernetip_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("ethernetip"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Ethernetip, (s.start, s.len()))),
            tag(Token::Kw("nop"))
                .map(|(_, s)| ParsedField::L7StringField("EIP_NOP", "NOP", (s.start, s.len()))),
            tag(Token::Kw("listidentity")).map(|(_, s)| {
                ParsedField::L7StringField("CMD", "LIST_IDENTITY", (s.start, s.len()))
            }),
            tag(Token::Kw("listinterfaces")).map(|(_, s)| {
                ParsedField::L7StringField("CMD", "LIST_INTERFACES", (s.start, s.len()))
            }),
            tag(Token::Kw("listservices")).map(|(_, s)| {
                ParsedField::L7StringField("CMD", "LIST_SERVICES", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Kw("registersession")).map(|(_, s)| {
                ParsedField::L7StringField("CMD", "REGISTER_SESSION", (s.start, s.len()))
            }),
            tag(Token::Kw("unregistersession")).map(|(_, s)| {
                ParsedField::L7StringField("CMD", "UNREGISTER_SESSION", (s.start, s.len()))
            }),
            tag(Token::Kw("sendrrdata")).map(|(_, s)| {
                ParsedField::L7StringField("CMD", "SEND_RR_DATA", (s.start, s.len()))
            }),
            tag(Token::Kw("sendunitdata")).map(|(_, s)| {
                ParsedField::L7StringField("CMD", "SEND_UNIT_DATA", (s.start, s.len()))
            }),
            (tag(Token::Kw("cmd")), parse_any_str).map(|((_, s), v)| {
                ParsedField::L7StringField("CMD", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("status")), parse_u32).map(|((_, s), v)| {
                ParsedField::L7U32Field("STATUS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("sessionhandle")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SESSION_HANDLE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("context")), cut_err(parse_u64)).map(|((_, s), v)| {
                ParsedField::L7U64Field("CONTEXT", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("cipservice")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CIP_SERVICE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("cipclass")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CIP_CLASS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("cipinstance")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CIP_INSTANCE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("cipattr")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CIP_ATTR", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
