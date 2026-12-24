//! 4G LTE X2 Application Protocol (X2AP, 3GPP TS 36.423) Layer 7 winnow parser combinators.
//!
//! This module parses `x2ap` frame declarations targeting SCTP port `36422` (PPID `27`),
//! recognizing procedure selector flags (`x2setupreq`, `x2setupresp`, `handoverreq`, `reset`)
//! and inter-eNB 3GPP PLMN identity modifiers (`enbid`, `mcc`, `mnc`) into protocol-scoped
//! [`ParsedField`] entries within a bounded `alt` combinator with `cut_err` diagnostics.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses an `x2ap` protocol keyword, procedure flag, or eNB/PLMN modifier.
pub(crate) fn parse_x2ap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("x2ap"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::X2ap, (s.start, s.end - s.start))),
        tag(Token::Kw("x2setupreq"))
            .map(|(_, s)| ParsedField::L7Flag("X2AP_X2_SETUP_REQ", (s.start, s.end - s.start))),
        tag(Token::Kw("x2setupresp"))
            .map(|(_, s)| ParsedField::L7Flag("X2AP_X2_SETUP_RESP", (s.start, s.end - s.start))),
        tag(Token::Kw("handoverreq"))
            .map(|(_, s)| ParsedField::L7Flag("X2AP_HANDOVER_REQ", (s.start, s.end - s.start))),
        tag(Token::Kw("reset"))
            .map(|(_, s)| ParsedField::L7Flag("X2AP_RESET", (s.start, s.end - s.start))),
        (tag(Token::Kw("enbid")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("X2AP_ENB_ID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("mcc")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("X2AP_MCC", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("mnc")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("X2AP_MNC", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
