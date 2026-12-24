//! 5G NR F1 Application Protocol (F1AP, 3GPP TS 38.473) Layer 7 winnow parser combinators.
//!
//! This module parses `f1ap` frame declarations targeting SCTP port `38472` (PPID `62`),
//! extracting procedure selector flags (`f1setupreq`, `f1setupresp`, `reset`, `gnbduconfigupd`)
//! and disaggregated Open RAN CU/DU identity modifiers (`transid`, `gnbduid`, `gnbduname`)
//! into protocol-scoped [`ParsedField`] variants with `cut_err` argument checks.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u8, parse_u64, tag};

/// Parses an `f1ap` protocol keyword, procedure flag, or DU configuration modifier.
pub(crate) fn parse_f1ap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("f1ap"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::F1ap, (s.start, s.end - s.start))),
        tag(Token::Kw("f1setupreq"))
            .map(|(_, s)| ParsedField::L7Flag("F1AP_F1_SETUP_REQ", (s.start, s.end - s.start))),
        tag(Token::Kw("f1setupresp"))
            .map(|(_, s)| ParsedField::L7Flag("F1AP_F1_SETUP_RESP", (s.start, s.end - s.start))),
        tag(Token::Kw("reset"))
            .map(|(_, s)| ParsedField::L7Flag("F1AP_RESET", (s.start, s.end - s.start))),
        tag(Token::Kw("gnbduconfigupd")).map(|(_, s)| {
            ParsedField::L7Flag("F1AP_GNB_DU_CONFIG_UPD", (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("transid")), cut_err(parse_u8)).map(|((_, s), v)| {
            ParsedField::L7U32Field("F1AP_TRANS_ID", u32::from(v), (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("gnbduid")), cut_err(parse_u64)).map(|((_, s), v)| {
            ParsedField::L7U64Field("F1AP_GNB_DU_ID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("gnbduname")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("F1AP_GNB_DU_NAME", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
