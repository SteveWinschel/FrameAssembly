//! Next Hop Resolution Protocol (RFC 2332) parser combinator for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for NHRP (`nhrp`) statements in
//! `.frasm` specifications. It recognizes the `nhrp` keyword, packet types (`resolutionreq`,
//! `resolutionrep`, `registrationreq`, `registrationrep`, `purgereq`, `trafficind`), the
//! `directip` encapsulation flag selecting IP protocol `54` over Cisco DMVPN GRE `0x2001`,
//! `reqid`, `nbma`, and `protoaddr`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_u32, tag};

/// Parses an NHRP (RFC 2332) protocol declaration or packet modifier field.
pub(crate) fn parse_nhrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Nhrp)
                .map(|(_, s)| ParsedField::Protocol(Protocol::Nhrp, (s.start, s.len()))),
            tag(Token::Resolutionreq).map(|(_, s)| {
                ParsedField::L7StringField("NHRP_TYPE", "resolutionreq", (s.start, s.len()))
            }),
            tag(Token::Resolutionrep).map(|(_, s)| {
                ParsedField::L7StringField("NHRP_TYPE", "resolutionrep", (s.start, s.len()))
            }),
            tag(Token::Registrationreq).map(|(_, s)| {
                ParsedField::L7StringField("NHRP_TYPE", "registrationreq", (s.start, s.len()))
            }),
            tag(Token::Registrationrep).map(|(_, s)| {
                ParsedField::L7StringField("NHRP_TYPE", "registrationrep", (s.start, s.len()))
            }),
            tag(Token::Purgereq).map(|(_, s)| {
                ParsedField::L7StringField("NHRP_TYPE", "purgereq", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Trafficind).map(|(_, s)| {
                ParsedField::L7StringField("NHRP_TYPE", "trafficind", (s.start, s.len()))
            }),
            tag(Token::Directip)
                .map(|(_, s)| ParsedField::L7Flag("NHRP_DIRECTIP", (s.start, s.len()))),
            (tag(Token::ReqId), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("NHRP_REQID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Nbma), cut_err(parse_ip))
                .map(|((_, s), v)| ParsedField::L7IpField("NHRP_NBMA", v, (s.start, s.len()))),
            (tag(Token::Protoaddr), cut_err(parse_ip)).map(|((_, s), v)| {
                ParsedField::L7IpField("NHRP_PROTOADDR", v, (s.start, s.len()))
            }),
        )),
    ))
    .parse_next(input)
}
