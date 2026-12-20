//! OpenVPN wire protocol Layer 3 and TCP framing parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for OpenVPN (`openvpn`, UDP port `1194`
//! by default or TCP port `1194` via `transport tcp`) statements in `.frasm` specifications.
//! It recognizes the `openvpn` keyword, control and data opcodes (`hardresetclientv2`,
//! `hardresetserverv2`, `controlv1`, `ackv1`, `datav1`, `datav2`), 3-bit `keyid`, 64-bit
//! `sessionid`, 32-bit `pktid`, and 24-bit `peerid` fields.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, parse_u64, tag};

/// Parses an OpenVPN protocol declaration or wire header modifier field.
pub(crate) fn parse_openvpn_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Openvpn)
                .map(|(_, s)| ParsedField::Protocol(Protocol::Openvpn, (s.start, s.len()))),
            tag(Token::Hardresetclientv2).map(|(_, s)| {
                ParsedField::L7StringField("OPENVPN_TYPE", "hardresetclientv2", (s.start, s.len()))
            }),
            tag(Token::Hardresetserverv2).map(|(_, s)| {
                ParsedField::L7StringField("OPENVPN_TYPE", "hardresetserverv2", (s.start, s.len()))
            }),
            tag(Token::Controlv1).map(|(_, s)| {
                ParsedField::L7StringField("OPENVPN_TYPE", "controlv1", (s.start, s.len()))
            }),
            tag(Token::Ackv1).map(|(_, s)| {
                ParsedField::L7StringField("OPENVPN_TYPE", "ackv1", (s.start, s.len()))
            }),
            tag(Token::Datav1).map(|(_, s)| {
                ParsedField::L7StringField("OPENVPN_TYPE", "datav1", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Datav2).map(|(_, s)| {
                ParsedField::L7StringField("OPENVPN_TYPE", "datav2", (s.start, s.len()))
            }),
            (tag(Token::Keyid), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("OPENVPN_KEYID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::SessionId), cut_err(parse_u64)).map(|((_, s), v)| {
                ParsedField::L7U64Field("OPENVPN_SESSIONID", v, (s.start, s.len()))
            }),
            (tag(Token::PktId), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("OPENVPN_PKTID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::PeerId), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("OPENVPN_PEERID", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
