//! IEEE 802.1D Spanning Tree (`stp`) and IEEE 802.1w Rapid Spanning Tree (`rstp`) BPDU parser.
//!
//! This module implements the winnow parser combinator for Spanning Tree Protocol Bridge Protocol
//! Data Units (BPDUs). It supports root bridge identifier (`rootid`), designated bridge identifier
//! (`bridgeid`), port identifier (`portid`), root path cost (`cost`), timer parameters (`maxage`,
//! `hellotime`, `forwarddelay`), topology change flags (`flags`), and Rapid Spanning Tree mode (`rstp`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{
    ParsedField, Stream, parse_any_str, parse_str_val, parse_u8, parse_u16, parse_u32, tag,
};

/// Parses an STP protocol declaration or BPDU field.
pub(crate) fn parse_stp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("stp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Stp, (s.start, s.len()))),
            (tag(Token::Kw("rootid")), cut_err(parse_any_str))
                .map(|((_, s), v)| ParsedField::RootId(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("bridgeid")), cut_err(parse_any_str))
                .map(|((_, s), v)| ParsedField::BridgeId(v, (s.start, s.end - s.start))),
            (
                tag(Token::Kw("portid")),
                cut_err(alt((
                    parse_u16.map(|p| (None, Some(p))),
                    parse_str_val.map(|s| (Some(s), None)),
                ))),
            )
                .map(|((_, s), (ps, pu))| {
                    ParsedField::PortIdVal(ps, pu, (s.start, s.end - s.start))
                }),
            (tag(Token::Kw("cost")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::Cost(v, (s.start, s.end - s.start))),
        )),
        alt((
            (tag(Token::Kw("maxage")), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::MaxAge(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("hellotime")), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::HelloTime(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("forwarddelay")), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::ForwardDelay(v, (s.start, s.end - s.start))),
            tag(Token::Kw("rstp")).map(|(_, s)| ParsedField::Rstp((s.start, s.len()))),
            (tag(Token::Kw("flags")), cut_err(parse_u8))
                .map(|((_, s), v)| ParsedField::FlagsByte(v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
