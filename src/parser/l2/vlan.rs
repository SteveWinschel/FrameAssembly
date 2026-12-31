//! IEEE 802.1Q Virtual Local Area Network (`vlan`) tag parser for FrameAssembly.
//!
//! This module implements the winnow parser combinator for IEEE 802.1Q single-tagged Ethernet
//! frames and cross-layer VLAN modifiers. It parses 12-bit VLAN identifiers (`vlan <vid>`),
//! 3-bit Priority Code Point values (`pcp <0..7>`), and 1-bit Drop Eligible Indicator flags
//! (`dei <0..1>`) into spanned [`ParsedField`] variants for semantic range verification.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::lexer::Token;
use crate::parser::config::has_optional_num_arg;
use crate::parser::{ParsedField, Stream, parse_u8, parse_u32, tag};

/// Parses a VLAN tag or modifier field.
pub(crate) fn parse_vlan_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        |i: &mut Stream<'i, 'a>| {
            let (_, s) = tag(Token::Kw("vlan")).parse_next(i)?;
            let v = if has_optional_num_arg(i) {
                Some(cut_err(parse_u32).parse_next(i)?)
            } else {
                None
            };
            Ok(ParsedField::Vlan(
                v.unwrap_or(1),
                (s.start, s.end - s.start),
            ))
        },
        (tag(Token::Kw("pcp")), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::Pcp(v, (s.start, s.end - s.start))),
        (tag(Token::Kw("dei")), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::Dei(v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
