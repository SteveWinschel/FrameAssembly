//! LonTalk / CEA-852 CNIP (`lon`) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for CEA-852 Component Network IP (CNIP)
//! and encapsulated LonTalk frames over UDP port `1628` in FrameAssembly `.frasm` specifications.
//! It recognizes the `lon` protocol keyword, CNIP message type keywords (`data`, `config`,
//! `statusreq`, `statusresp`), the 32-bit `sessionid`, and LonTalk `subnet`/`node` addressing.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses a LonTalk / CEA-852 CNIP protocol declaration, packet type, session, or address field.
pub(crate) fn parse_lon_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("lon"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Lon, (s.start, s.len()))),
        tag(Token::Kw("data"))
            .map(|(_, s)| ParsedField::L7StringField("LON_MSG_TYPE", "data", (s.start, s.len()))),
        tag(Token::Kw("config"))
            .map(|(_, s)| ParsedField::L7StringField("LON_MSG_TYPE", "config", (s.start, s.len()))),
        tag(Token::Kw("statusreq")).map(|(_, s)| {
            ParsedField::L7StringField("LON_MSG_TYPE", "statusreq", (s.start, s.len()))
        }),
        tag(Token::Kw("statusresp")).map(|(_, s)| {
            ParsedField::L7StringField("LON_MSG_TYPE", "statusresp", (s.start, s.len()))
        }),
        (tag(Token::Kw("sessionid")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("LON_SESSION_ID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("subnet")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("LON_SUBNET", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("node")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("LON_NODE", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
