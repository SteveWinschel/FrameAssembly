//! Packet Forwarding Control Protocol (`pfcp`, 3GPP TS 29.244) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for 3GPP TS 29.244 `pfcp` N4/Sx
//! signaling frames over UDP port `8805` in FrameAssembly `.frasm` specifications. It recognizes
//! the `pfcp` protocol keyword, Node and Session message shorthands (`heartbeatrequest`,
//! `heartbeatresponse`, `associationsetuprequest`, `associationsetupresponse`,
//! `sessionestablishmentrequest`, `sessionestablishmentresponse`, `sessionmodificationrequest`,
//! `sessionmodificationresponse`, `sessiondeletionrequest`, `sessiondeletionresponse`, or
//! `msgtype`), 64-bit `seid`, 24-bit `seqnum`, `cause`, `nodeid`, and `recovery` attributes.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u32, parse_u64, tag};

/// Parses a PFCP protocol declaration or N4/Sx control-plane field.
pub(crate) fn parse_pfcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("pfcp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Pfcp, (s.start, s.len()))),
            tag(Token::Kw("heartbeatrequest")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "HEARTBEATREQUEST", (s.start, s.len()))
            }),
            tag(Token::Kw("heartbeatresponse")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "HEARTBEATRESPONSE", (s.start, s.len()))
            }),
            tag(Token::Kw("associationsetuprequest")).map(|(_, s)| {
                ParsedField::L7StringField(
                    "MSG_TYPE",
                    "ASSOCIATIONSETUPREQUEST",
                    (s.start, s.len()),
                )
            }),
            tag(Token::Kw("associationsetupresponse")).map(|(_, s)| {
                ParsedField::L7StringField(
                    "MSG_TYPE",
                    "ASSOCIATIONSETUPRESPONSE",
                    (s.start, s.len()),
                )
            }),
            tag(Token::Kw("sessionestablishmentrequest")).map(|(_, s)| {
                ParsedField::L7StringField(
                    "MSG_TYPE",
                    "SESSIONESTABLISHMENTREQUEST",
                    (s.start, s.len()),
                )
            }),
            tag(Token::Kw("sessionestablishmentresponse")).map(|(_, s)| {
                ParsedField::L7StringField(
                    "MSG_TYPE",
                    "SESSIONESTABLISHMENTRESPONSE",
                    (s.start, s.len()),
                )
            }),
        )),
        alt((
            tag(Token::Kw("sessionmodificationrequest")).map(|(_, s)| {
                ParsedField::L7StringField(
                    "MSG_TYPE",
                    "SESSIONMODIFICATIONREQUEST",
                    (s.start, s.len()),
                )
            }),
            tag(Token::Kw("sessionmodificationresponse")).map(|(_, s)| {
                ParsedField::L7StringField(
                    "MSG_TYPE",
                    "SESSIONMODIFICATIONRESPONSE",
                    (s.start, s.len()),
                )
            }),
            tag(Token::Kw("sessiondeletionrequest")).map(|(_, s)| {
                ParsedField::L7StringField("MSG_TYPE", "SESSIONDELETIONREQUEST", (s.start, s.len()))
            }),
            tag(Token::Kw("sessiondeletionresponse")).map(|(_, s)| {
                ParsedField::L7StringField(
                    "MSG_TYPE",
                    "SESSIONDELETIONRESPONSE",
                    (s.start, s.len()),
                )
            }),
            (tag(Token::Kw("msgtype")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("MSG_TYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("seid")), cut_err(parse_u64))
                .map(|((_, s), v)| ParsedField::L7U64Field("SEID", v, (s.start, s.end - s.start))),
        )),
        alt((
            (tag(Token::Kw("seqnum")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SEQ_NUM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("cause")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("CAUSE", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("nodeid")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("NODE_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("recovery")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("RECOVERY", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
