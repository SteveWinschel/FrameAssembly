//! IPv6 Neighbor Discovery Protocol (`ndp`, RFC 4861) field parser for FrameAssembly.
//!
//! This module implements the winnow parser combinator for `ndp` ICMPv6 neighbor and router
//! discovery frames. It parses message types (`routersolicit`, `routeradvert`,
//! `neighborsolicit`, `neighboradvert`, `redirect`), target IPv6 addresses (`target`),
//! Source and Target Link-Layer Address options (`slla`, `tlla`), and router lifetime intervals (`routerlifetime`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_mac, parse_u16, tag};

/// Parses an NDP protocol declaration or option field.
pub(crate) fn parse_ndp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("ndp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Ndp, (s.start, s.len()))),
            tag(Token::Kw("routersolicit"))
                .map(|(_, s)| ParsedField::NdpType(NdpType::RouterSolicit, (s.start, s.len()))),
            tag(Token::Kw("routeradvert"))
                .map(|(_, s)| ParsedField::NdpType(NdpType::RouterAdvert, (s.start, s.len()))),
            tag(Token::Kw("neighborsolicit"))
                .map(|(_, s)| ParsedField::NdpType(NdpType::NeighborSolicit, (s.start, s.len()))),
            tag(Token::Kw("neighboradvert"))
                .map(|(_, s)| ParsedField::NdpType(NdpType::NeighborAdvert, (s.start, s.len()))),
            tag(Token::Kw("redirect"))
                .map(|(_, s)| ParsedField::NdpType(NdpType::Redirect, (s.start, s.len()))),
        )),
        alt((
            (tag(Token::Kw("target")), cut_err(parse_ip)).map(|((_, s), v)| {
                ParsedField::TargetVal(Some(v), None, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("slla")), cut_err(parse_mac))
                .map(|((_, s), v)| ParsedField::Slla(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("tlla")), cut_err(parse_mac))
                .map(|((_, s), v)| ParsedField::Tlla(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("routerlifetime")), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::RouterLifetime(v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
