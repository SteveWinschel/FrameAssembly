//! NetBIOS Datagram Service (NBDGM, RFC 1001 / RFC 1002) Layer 7 field parser.
//!
//! Implements the `winnow` parser combinator for NetBIOS Datagram Service (`nbdgm`) packets
//! carried over UDP port `138` in FrameAssembly `.frasm` specifications. Parses the `nbdgm`
//! protocol keyword, datagram message types (`directunique`, `directgroup`, `broadcast`, `error`,
//! `queryreq`), Datagram ID (`dgmid`), and RFC 1001 endpoint names (`srcname`, `dstname`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses an NBDGM (`nbdgm`) protocol declaration or datagram modifier.
pub(crate) fn parse_nbdgm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("nbdgm"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Nbdgm, (s.start, s.len()))),
            tag(Token::Kw("directunique")).map(|(_, s)| {
                ParsedField::L7StringField("NBDGM_MSG_TYPE", "directunique", (s.start, s.len()))
            }),
            tag(Token::Kw("directgroup")).map(|(_, s)| {
                ParsedField::L7StringField("NBDGM_MSG_TYPE", "directgroup", (s.start, s.len()))
            }),
            tag(Token::Kw("broadcast")).map(|(_, s)| {
                ParsedField::L7StringField("NBDGM_MSG_TYPE", "broadcast", (s.start, s.len()))
            }),
            tag(Token::Kw("error")).map(|(_, s)| {
                ParsedField::L7StringField("NBDGM_MSG_TYPE", "error", (s.start, s.len()))
            }),
            tag(Token::Kw("queryreq")).map(|(_, s)| {
                ParsedField::L7StringField("NBDGM_MSG_TYPE", "queryreq", (s.start, s.len()))
            }),
        )),
        alt((
            (tag(Token::Kw("dgmid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("NBDGM_DGMID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("srcname")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("NBDGM_SRCNAME", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("dstname")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("NBDGM_DSTNAME", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
