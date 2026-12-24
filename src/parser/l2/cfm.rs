//! IEEE 802.1ag CFM and ITU-T Y.1731 / G.8032 parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for Layer 2 Ethernet OAM (`cfm`)
//! statements in `.frasm` specifications. It recognizes the `cfm` protocol keyword, PDU opcode
//! modifiers (`ccm`, `lbm`, `lbr`, `ltm`, `ltr`, `dmm`, `dmr`, `raps`), 3-bit Maintenance Domain
//! Level `mdlevel`, 16-bit endpoint identifier `mepid`, `maid` string, and 32-bit `seqnum`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses an IEEE 802.1ag / Y.1731 CFM protocol declaration or OAM modifier field.
pub(crate) fn parse_cfm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("cfm"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Cfm, (s.start, s.len()))),
            tag(Token::Kw("ccm"))
                .map(|(_, s)| ParsedField::L7StringField("CFM_TYPE", "ccm", (s.start, s.len()))),
            tag(Token::Kw("lbm"))
                .map(|(_, s)| ParsedField::L7StringField("CFM_TYPE", "lbm", (s.start, s.len()))),
            tag(Token::Kw("lbr"))
                .map(|(_, s)| ParsedField::L7StringField("CFM_TYPE", "lbr", (s.start, s.len()))),
            tag(Token::Kw("ltm"))
                .map(|(_, s)| ParsedField::L7StringField("CFM_TYPE", "ltm", (s.start, s.len()))),
            tag(Token::Kw("ltr"))
                .map(|(_, s)| ParsedField::L7StringField("CFM_TYPE", "ltr", (s.start, s.len()))),
            tag(Token::Kw("dmm"))
                .map(|(_, s)| ParsedField::L7StringField("CFM_TYPE", "dmm", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("dmr"))
                .map(|(_, s)| ParsedField::L7StringField("CFM_TYPE", "dmr", (s.start, s.len()))),
            tag(Token::Kw("raps"))
                .map(|(_, s)| ParsedField::L7StringField("CFM_TYPE", "raps", (s.start, s.len()))),
            (tag(Token::Kw("mdlevel")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CFM_MDLEVEL", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("mepid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CFM_MEPID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("maid")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("CFM_MAID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("seqnum")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("CFM_SEQNUM", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
