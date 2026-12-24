//! Beckhoff TwinCAT ADS/AMS (`ams`) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for Beckhoff TwinCAT ADS/AMS frames over
//! TCP port `48898` in FrameAssembly `.frasm` specifications. It recognizes the `ams` protocol
//! keyword, ADS command modes (`readdeviceinfo`, `read`, `write`, `readstate`, `writectrl`,
//! `readwrite`), `response` flag, 6-octet NetIDs (`targetnetid`, `srcnetid`), AMS ports
//! (`dstamsport`, `srcamsport` avoiding L4 `srcport`/`dstport`), `indexgroup`, `indexoffset`,
//! and `invokeid`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u32, tag};

/// Parses a Beckhoff TwinCAT ADS/AMS protocol declaration or command/addressing modifier field.
pub(crate) fn parse_ams_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("ams"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Ams, (s.start, s.len()))),
            tag(Token::Kw("readdeviceinfo")).map(|(_, s)| {
                ParsedField::L7StringField("AMS_CMD", "readdeviceinfo", (s.start, s.len()))
            }),
            tag(Token::Kw("read"))
                .map(|(_, s)| ParsedField::L7StringField("AMS_CMD", "read", (s.start, s.len()))),
            tag(Token::Kw("write"))
                .map(|(_, s)| ParsedField::L7StringField("AMS_CMD", "write", (s.start, s.len()))),
            tag(Token::Kw("readstate")).map(|(_, s)| {
                ParsedField::L7StringField("AMS_CMD", "readstate", (s.start, s.len()))
            }),
            tag(Token::Kw("writectrl")).map(|(_, s)| {
                ParsedField::L7StringField("AMS_CMD", "writectrl", (s.start, s.len()))
            }),
            tag(Token::Kw("readwrite")).map(|(_, s)| {
                ParsedField::L7StringField("AMS_CMD", "readwrite", (s.start, s.len()))
            }),
            tag(Token::Kw("response"))
                .map(|(_, s)| ParsedField::L7Flag("AMS_RESPONSE", (s.start, s.len()))),
        )),
        alt((
            (tag(Token::Kw("targetnetid")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("AMS_TARGET_NET_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("srcnetid")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("AMS_SRC_NET_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("dstamsport")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AMS_DST_PORT", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("srcamsport")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AMS_SRC_PORT", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("indexgroup")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AMS_INDEX_GROUP", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("indexoffset")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AMS_INDEX_OFFSET", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("invokeid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AMS_INVOKE_ID", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
