//! Internet Group Management Protocol (`igmp`, RFC 1112 / RFC 2236 / RFC 3376) parser.
//!
//! This module implements the winnow parser combinator for IPv4 `igmp` multicast group membership
//! statements. It supports membership operations (`query`, `report`, `leave`), protocol version
//! shorthands (`v1`, `v2`, `v3`, or `version <1..3>`), multicast group addresses (`group <ipv4>`),
//! and maximum response time intervals (`maxresp <u8>`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_u8, tag};

/// Parses an IGMP protocol declaration or message field.
pub(crate) fn parse_igmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("igmp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Igmp, (s.start, s.len()))),
            tag(Token::Kw("query"))
                .map(|(_, s)| ParsedField::IgmpType(IgmpType::Query, (s.start, s.len()))),
            tag(Token::Kw("report"))
                .map(|(_, s)| ParsedField::IgmpType(IgmpType::Report, (s.start, s.len()))),
            tag(Token::Kw("leave"))
                .map(|(_, s)| ParsedField::IgmpType(IgmpType::Leave, (s.start, s.len()))),
            tag(Token::Kw("v1")).map(|(_, s)| ParsedField::VersionByte(1, (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("v2")).map(|(_, s)| ParsedField::VersionByte(2, (s.start, s.len()))),
            tag(Token::Kw("v3")).map(|(_, s)| ParsedField::VersionByte(3, (s.start, s.len()))),
            (tag(Token::Kw("version")), parse_u8)
                .map(|((_, s), v)| ParsedField::VersionByte(v, (s.start, s.end - s.start))),
            (
                tag(Token::Kw("group")),
                alt((
                    parse_ip.map(|ip| (Some(ip), None)),
                    parse_u8.map(|u| (None, Some(u))),
                )),
            )
                .map(|((_, s), (ip, u))| ParsedField::GroupVal(ip, u, (s.start, s.end - s.start))),
            (tag(Token::Kw("maxresp")), cut_err(parse_u8))
                .map(|((_, s), v)| ParsedField::MaxResp(v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
