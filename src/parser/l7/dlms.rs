//! DLMS/COSEM (`dlms`, IEC 62056) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for DLMS/COSEM Wrapper Protocol Data Unit
//! (WPDU) frames over TCP or UDP port `4059` in FrameAssembly `.frasm` specifications. It
//! recognizes the `dlms` protocol keyword, COSEM APDU selectors (`aarq`, `aare`, `getrequest`,
//! `getresponse`, `setrequest`, `actionrequest`), logical wrapper ports (`clientwport`,
//! `serverwport`), the COSEM `invokeid` byte, and dotted `obis` object identifiers.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u32, tag};

/// Parses a DLMS/COSEM protocol declaration, APDU selector, wrapper port, invoke ID, or OBIS field.
pub(crate) fn parse_dlms_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("dlms"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Dlms, (s.start, s.len()))),
            tag(Token::Kw("aarq")).map(|(_, s)| {
                ParsedField::L7StringField("DLMS_MSG_TYPE", "aarq", (s.start, s.len()))
            }),
            tag(Token::Kw("aare")).map(|(_, s)| {
                ParsedField::L7StringField("DLMS_MSG_TYPE", "aare", (s.start, s.len()))
            }),
            tag(Token::Kw("getrequest")).map(|(_, s)| {
                ParsedField::L7StringField("DLMS_MSG_TYPE", "getrequest", (s.start, s.len()))
            }),
            tag(Token::Kw("getresponse")).map(|(_, s)| {
                ParsedField::L7StringField("DLMS_MSG_TYPE", "getresponse", (s.start, s.len()))
            }),
            tag(Token::Kw("setrequest")).map(|(_, s)| {
                ParsedField::L7StringField("DLMS_MSG_TYPE", "setrequest", (s.start, s.len()))
            }),
            tag(Token::Kw("actionrequest")).map(|(_, s)| {
                ParsedField::L7StringField("DLMS_MSG_TYPE", "actionrequest", (s.start, s.len()))
            }),
        )),
        alt((
            (tag(Token::Kw("clientwport")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("DLMS_CLIENT_WPORT", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("serverwport")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("DLMS_SERVER_WPORT", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("invokeid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("DLMS_INVOKE_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("obis")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("DLMS_OBIS", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
