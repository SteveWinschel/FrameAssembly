//! 5G NG-RAN Xn Application Protocol (XnAP, 3GPP TS 38.423) Layer 7 winnow parser combinators.
//!
//! This module parses `xnap` frame declarations for SCTP port `38422` (PPID `61`), recognizing
//! procedure selector flags (`xnsetupreq`, `xnsetupresp`, `handoverreq`, `ngreset`) alongside
//! 5G NG-RAN global node and 3GPP PLMN modifiers (`gnbid`, `mcc`, `mnc`) into protocol-scoped
//! [`ParsedField`] entries with deterministic `cut_err` argument validation.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses an `xnap` protocol keyword, procedure flag, or node/PLMN modifier.
pub(crate) fn parse_xnap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("xnap"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Xnap, (s.start, s.end - s.start))),
        tag(Token::Kw("xnsetupreq"))
            .map(|(_, s)| ParsedField::L7Flag("XNAP_XN_SETUP_REQ", (s.start, s.end - s.start))),
        tag(Token::Kw("xnsetupresp"))
            .map(|(_, s)| ParsedField::L7Flag("XNAP_XN_SETUP_RESP", (s.start, s.end - s.start))),
        tag(Token::Kw("handoverreq"))
            .map(|(_, s)| ParsedField::L7Flag("XNAP_HANDOVER_REQ", (s.start, s.end - s.start))),
        tag(Token::Kw("ngreset"))
            .map(|(_, s)| ParsedField::L7Flag("XNAP_NG_RESET", (s.start, s.end - s.start))),
        (tag(Token::Kw("gnbid")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("XNAP_GNB_ID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("mcc")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("XNAP_MCC", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("mnc")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("XNAP_MNC", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
