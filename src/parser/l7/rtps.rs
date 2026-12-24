//! OMG Data Distribution Service Real-Time Publish-Subscribe (`rtps`) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for OMG DDSI-RTPS v2.3 packets over UDP
//! port `7400` in FrameAssembly `.frasm` specifications. It recognizes the `rtps` protocol keyword,
//! submessage types (`data`, `heartbeat`, `acknack`, `gap`, `infots`, `infodst`), hexadecimal
//! 12-byte `guidprefix`, 32-bit entity identifiers (`readerid`, `writerid`), and 64-bit `seqnum`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_hex_bytes, parse_u32, parse_u64, tag};

/// Parses an OMG DDSI-RTPS protocol declaration or submessage attribute field.
pub(crate) fn parse_rtps_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("rtps"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Rtps, (s.start, s.len()))),
            tag(Token::Kw("data")).map(|(_, s)| {
                ParsedField::L7StringField("RTPS_MSG_TYPE", "data", (s.start, s.len()))
            }),
            tag(Token::Kw("heartbeat")).map(|(_, s)| {
                ParsedField::L7StringField("RTPS_MSG_TYPE", "heartbeat", (s.start, s.len()))
            }),
            tag(Token::Kw("acknack")).map(|(_, s)| {
                ParsedField::L7StringField("RTPS_MSG_TYPE", "acknack", (s.start, s.len()))
            }),
            tag(Token::Kw("gap")).map(|(_, s)| {
                ParsedField::L7StringField("RTPS_MSG_TYPE", "gap", (s.start, s.len()))
            }),
            tag(Token::Kw("infots")).map(|(_, s)| {
                ParsedField::L7StringField("RTPS_MSG_TYPE", "infots", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Kw("infodst")).map(|(_, s)| {
                ParsedField::L7StringField("RTPS_MSG_TYPE", "infodst", (s.start, s.len()))
            }),
            (tag(Token::Kw("guidprefix")), cut_err(parse_hex_bytes)).map(|((_, s), v)| {
                ParsedField::L7BytesField("RTPS_GUID_PREFIX", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("readerid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("RTPS_READER_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("writerid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("RTPS_WRITER_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("seqnum")), cut_err(parse_u64)).map(|((_, s), v)| {
                ParsedField::L7U64Field("RTPS_SEQ_NUM", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
