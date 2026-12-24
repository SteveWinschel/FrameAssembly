//! OPC Unified Architecture (OPC UA Binary Protocol) Layer 7 industrial field parser.
//!
//! This module implements the `winnow` parser combinator for IEC 62541 `opcua` binary TCP
//! connection and secure channel messages in FrameAssembly `.frasm` specifications. It recognizes
//! the `opcua` protocol keyword, 3-character message types (`msgtype`, e.g., `"HEL"`, `"ACK"`,
//! `"OPN"`, `"MSG"`, `"CLO"`), chunk flags (`chunktype`), secure channel IDs
//! (`securechannelid`), security token IDs (`tokenid`), sequence numbers (`seqnum`), request
//! IDs (`reqid`), endpoint URLs (`endpointurl`), and target node identifiers (`nodeid`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u32, tag};

/// Parses an OPC UA protocol declaration or secure channel field.
pub(crate) fn parse_opcua_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("opcua"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Opcua, (s.start, s.len()))),
            (tag(Token::Kw("msgtype")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("MSG_TYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("chunktype")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("CHUNK_TYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("securechannelid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SECURE_CHANNEL_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("tokenid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("TOKEN_ID", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("seqnum")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SEQ_NUM", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("reqid")), parse_u32).map(|((_, s), v)| {
                ParsedField::L7U32Field("REQ_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("endpointurl")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("ENDPOINT_URL", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("nodeid")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("NODE_ID", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
