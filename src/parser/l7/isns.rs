//! Internet Storage Name Service (iSNS, RFC 4171) Layer 7 winnow parser combinators.
//!
//! This module parses `isns` frame declarations targeting TCP and UDP port `3205`, recognizing
//! RFC 4171 iSNSP function flags (`devattrreg`, `devattrqry`, `devgetnext`, `scn`, `response`),
//! 16-bit transaction identifiers (`txid`), and iSCSI Qualified Name string attributes
//! (`iscsiname`) into protocol-scoped [`ParsedField`] entries using `cut_err`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u16, tag};

/// Parses an `isns` protocol keyword, function flag, or storage discovery attribute modifier.
pub(crate) fn parse_isns_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("isns"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Isns, (s.start, s.end - s.start))),
        tag(Token::Kw("devattrreg"))
            .map(|(_, s)| ParsedField::L7Flag("ISNS_DEV_ATTR_REG", (s.start, s.end - s.start))),
        tag(Token::Kw("devattrqry"))
            .map(|(_, s)| ParsedField::L7Flag("ISNS_DEV_ATTR_QRY", (s.start, s.end - s.start))),
        tag(Token::Kw("devgetnext"))
            .map(|(_, s)| ParsedField::L7Flag("ISNS_DEV_GET_NEXT", (s.start, s.end - s.start))),
        tag(Token::Kw("scn"))
            .map(|(_, s)| ParsedField::L7Flag("ISNS_SCN", (s.start, s.end - s.start))),
        tag(Token::Kw("response"))
            .map(|(_, s)| ParsedField::L7Flag("ISNS_RESPONSE", (s.start, s.end - s.start))),
        (tag(Token::Kw("txid")), cut_err(parse_u16)).map(|((_, s), v)| {
            ParsedField::L7U32Field("ISNS_TXID", u32::from(v), (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("iscsiname")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("ISNS_ISCSI_NAME", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
