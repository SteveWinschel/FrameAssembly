//! IEEE 802.1AB Link Layer Discovery Protocol (`lldp`) TLV parser for FrameAssembly.
//!
//! This module implements the winnow parser combinator for `lldp` neighbor discovery frames.
//! It parses mandatory and optional Type-Length-Value (TLV) attributes including Chassis ID
//! (`chassisid`), Port ID (`portid`), System Name (`sysname`), System Description (`sysdesc`),
//! and Management Address (`addr`) so the backend builder can serialize standards-compliant LLDP Data Units.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_str_val, parse_u16, tag};

/// Parses an LLDP protocol declaration or TLV field.
pub(crate) fn parse_lldp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("lldp"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Lldp, (s.start, s.len()))),
        (tag(Token::Kw("chassisid")), cut_err(parse_str_val))
            .map(|((_, s), v)| ParsedField::ChassisId(v, (s.start, s.end - s.start))),
        (tag(Token::Kw("sysname")), cut_err(parse_str_val))
            .map(|((_, s), v)| ParsedField::SysName(v, (s.start, s.end - s.start))),
        (tag(Token::Kw("sysdesc")), cut_err(parse_str_val))
            .map(|((_, s), v)| ParsedField::SysDesc(v, (s.start, s.end - s.start))),
        (
            tag(Token::Kw("portid")),
            cut_err(alt((
                parse_u16.map(|p| (None, Some(p))),
                parse_str_val.map(|s| (Some(s), None)),
            ))),
        )
            .map(|((_, s), (ps, pu))| ParsedField::PortIdVal(ps, pu, (s.start, s.end - s.start))),
        (tag(Token::Kw("addr")), parse_ip)
            .map(|((_, s), v)| ParsedField::L7IpField("LLDP_ADDR", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
