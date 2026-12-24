//! NetBIOS Session Service (NBSS, RFC 1001 / RFC 1002) Layer 7 field parser.
//!
//! Implements the `winnow` parser combinator for NetBIOS Session Service (`nbss`) packets over
//! TCP port `139` in FrameAssembly `.frasm` specifications. Parses the `nbss` protocol keyword,
//! message type shorthands (`sessionreq`, `posresp`, `negresp`, `retarget`, `keepalive`,
//! `message`), and RFC 1001 endpoint names (`calledname`, `callingname`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, tag};

/// Parses an NBSS (`nbss`) protocol declaration or session field modifier.
pub(crate) fn parse_nbss_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("nbss"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Nbss, (s.start, s.len()))),
            tag(Token::Kw("sessionreq")).map(|(_, s)| {
                ParsedField::L7StringField("NBSS_MSG_TYPE", "sessionreq", (s.start, s.len()))
            }),
            tag(Token::Kw("posresp")).map(|(_, s)| {
                ParsedField::L7StringField("NBSS_MSG_TYPE", "posresp", (s.start, s.len()))
            }),
            tag(Token::Kw("negresp")).map(|(_, s)| {
                ParsedField::L7StringField("NBSS_MSG_TYPE", "negresp", (s.start, s.len()))
            }),
            tag(Token::Kw("retarget")).map(|(_, s)| {
                ParsedField::L7StringField("NBSS_MSG_TYPE", "retarget", (s.start, s.len()))
            }),
            tag(Token::Kw("keepalive")).map(|(_, s)| {
                ParsedField::L7StringField("NBSS_MSG_TYPE", "keepalive", (s.start, s.len()))
            }),
            tag(Token::Kw("message")).map(|(_, s)| {
                ParsedField::L7StringField("NBSS_MSG_TYPE", "message", (s.start, s.len()))
            }),
        )),
        alt((
            (tag(Token::Kw("calledname")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("NBSS_CALLEDNAME", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("callingname")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("NBSS_CALLINGNAME", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
