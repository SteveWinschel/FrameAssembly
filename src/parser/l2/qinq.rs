//! IEEE 802.1ad Provider Bridging (`qinq`) double-VLAN tag parser for FrameAssembly.
//!
//! This module implements the winnow parser combinator for IEEE 802.1ad stacked VLAN (`qinq`)
//! frame statements and Layer 2 encapsulation modifiers. It parses outer service-provider VLAN
//! identifiers (`qinq <outer_vid>`) and inner customer VLAN identifiers (`innervlan <inner_vid>`)
//! into spanned [`ParsedField`] variants for downstream Ethernet header synthesis.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::lexer::Token;
use crate::parser::config::has_optional_num_arg;
use crate::parser::{ParsedField, Stream, parse_u16, tag};

/// Parses a QinQ double-VLAN tag or field.
pub(crate) fn parse_qinq_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        |i: &mut Stream<'i, 'a>| {
            let (_, s) = tag(Token::Kw("qinq")).parse_next(i)?;
            let v = if has_optional_num_arg(i) {
                Some(cut_err(parse_u16).parse_next(i)?)
            } else {
                None
            };
            Ok(ParsedField::Qinq(
                v.unwrap_or(1),
                (s.start, s.end - s.start),
            ))
        },
        (tag(Token::Kw("innervlan")), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::InnerVlan(v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
