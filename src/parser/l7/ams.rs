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
            tag(Token::Ams)
                .map(|(_, s)| ParsedField::Protocol(Protocol::Ams, (s.start, s.len()))),
            tag(Token::ReadDeviceInfo).map(|(_, s)| {
                ParsedField::L7StringField("AMS_CMD", "readdeviceinfo", (s.start, s.len()))
            }),
            tag(Token::Read)
                .map(|(_, s)| ParsedField::L7StringField("AMS_CMD", "read", (s.start, s.len()))),
            tag(Token::Write)
                .map(|(_, s)| ParsedField::L7StringField("AMS_CMD", "write", (s.start, s.len()))),
            tag(Token::ReadState).map(|(_, s)| {
                ParsedField::L7StringField("AMS_CMD", "readstate", (s.start, s.len()))
            }),
            tag(Token::WriteCtrl).map(|(_, s)| {
                ParsedField::L7StringField("AMS_CMD", "writectrl", (s.start, s.len()))
            }),
            tag(Token::ReadWrite).map(|(_, s)| {
                ParsedField::L7StringField("AMS_CMD", "readwrite", (s.start, s.len()))
            }),
            tag(Token::Response)
                .map(|(_, s)| ParsedField::L7Flag("AMS_RESPONSE", (s.start, s.len()))),
        )),
        alt((
            (tag(Token::TargetNetId), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("AMS_TARGET_NET_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::SrcNetId), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("AMS_SRC_NET_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::DstAmsPort), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AMS_DST_PORT", v, (s.start, s.end - s.start))
            }),
            (tag(Token::SrcAmsPort), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AMS_SRC_PORT", v, (s.start, s.end - s.start))
            }),
            (tag(Token::IndexGroup), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AMS_INDEX_GROUP", v, (s.start, s.end - s.start))
            }),
            (tag(Token::IndexOffset), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AMS_INDEX_OFFSET", v, (s.start, s.end - s.start))
            }),
            (tag(Token::InvokeId), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("AMS_INVOKE_ID", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
