//! FCoE Initialization Protocol (FIP, T11 FC-BB-5) Layer 2 field parser.
//!
//! Implements the `winnow` parser combinator for T11 FC-BB-5 FCoE Initialization Protocol
//! (`fip`, `EtherType = 0x8914`) Ethernet control frames in FrameAssembly `.frasm`
//! specifications. Parses the `fip` protocol keyword, control message opcode and subcode
//! shorthands (`vlanreq`, `vlanrep`, `sol`, `adv`, `flogi`), FCF MAC Address descriptor
//! (`fcfmac`), and FCoE VLAN Identifier descriptor (`vlanid`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_mac, parse_u32, tag};

/// Parses a FIP (`fip`) protocol declaration or descriptor modifier.
pub(crate) fn parse_fip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("fip"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Fip, (s.start, s.len()))),
        tag(Token::Kw("vlanreq")).map(|(_, s)| {
            ParsedField::L7StringField("FIP_MSG_TYPE", "vlanreq", (s.start, s.len()))
        }),
        tag(Token::Kw("vlanrep")).map(|(_, s)| {
            ParsedField::L7StringField("FIP_MSG_TYPE", "vlanrep", (s.start, s.len()))
        }),
        tag(Token::Kw("sol"))
            .map(|(_, s)| ParsedField::L7StringField("FIP_MSG_TYPE", "sol", (s.start, s.len()))),
        tag(Token::Kw("adv"))
            .map(|(_, s)| ParsedField::L7StringField("FIP_MSG_TYPE", "adv", (s.start, s.len()))),
        tag(Token::Kw("flogi"))
            .map(|(_, s)| ParsedField::L7StringField("FIP_MSG_TYPE", "flogi", (s.start, s.len()))),
        (tag(Token::Kw("fcfmac")), cut_err(parse_mac)).map(|((_, s), v)| {
            ParsedField::L7MacField("FIP_FCFMAC", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("vlanid")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("FIP_VLANID", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
