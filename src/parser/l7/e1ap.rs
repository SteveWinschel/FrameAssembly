//! 5G NR E1 Application Protocol (E1AP, 3GPP TS 38.463) Layer 7 winnow parser combinators.
//!
//! This module parses `e1ap` frame declarations targeting SCTP port `38462` (PPID `64`),
//! recognizing procedure selector flags (`e1setupreq`, `e1setupresp`, `reset`,
//! `bearerctxsetupreq`) and CU-UP/CU-CP control-plane modifiers (`transid`, `gnbcuupname`) into
//! protocol-scoped [`ParsedField`] entries within a bounded `alt` combinator using `cut_err`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u8, tag};

/// Parses an `e1ap` protocol keyword, procedure flag, or CU-UP modifier.
pub(crate) fn parse_e1ap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("e1ap"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::E1ap, (s.start, s.end - s.start))),
        tag(Token::Kw("e1setupreq"))
            .map(|(_, s)| ParsedField::L7Flag("E1AP_E1_SETUP_REQ", (s.start, s.end - s.start))),
        tag(Token::Kw("e1setupresp"))
            .map(|(_, s)| ParsedField::L7Flag("E1AP_E1_SETUP_RESP", (s.start, s.end - s.start))),
        tag(Token::Kw("reset"))
            .map(|(_, s)| ParsedField::L7Flag("E1AP_RESET", (s.start, s.end - s.start))),
        tag(Token::Kw("bearerctxsetupreq")).map(|(_, s)| {
            ParsedField::L7Flag("E1AP_BEARER_CTX_SETUP_REQ", (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("transid")), cut_err(parse_u8)).map(|((_, s), v)| {
            ParsedField::L7U32Field("E1AP_TRANS_ID", u32::from(v), (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("gnbcuupname")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("E1AP_GNB_CU_UP_NAME", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
