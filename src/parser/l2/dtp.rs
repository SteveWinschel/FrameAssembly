//! Cisco Dynamic Trunking Protocol (`dtp`, LLC/SNAP PID `0x2004`) Layer 2 field parser.
//!
//! Implements the `winnow` parser combinator for Cisco Dynamic Trunking Protocol (`dtp`) Layer 2
//! trunk negotiation frames encapsulated over IEEE 802.3 LLC/SNAP (`00:00:0C:0x2004`) in
//! FrameAssembly `.frasm` specifications. Recognizes the `dtp` protocol keyword alongside Domain
//! (`domain`), Trunk Status (`trunkstatus`), Trunk Type (`trunktype`), and Neighbor MAC
//! (`neighbor`) TLV modifiers.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_mac, parse_str_val, parse_u32, tag};

/// Parses a DTP (`dtp`) protocol declaration or TLV modifier.
pub(crate) fn parse_dtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("dtp"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Dtp, (s.start, s.len()))),
        (tag(Token::Kw("domain")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("DTP_DOMAIN", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("trunkstatus")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("DTP_TRUNKSTATUS", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("trunktype")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("DTP_TRUNKTYPE", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("neighbor")), cut_err(parse_mac)).map(|((_, s), v)| {
            ParsedField::L7MacField("DTP_NEIGHBOR", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
