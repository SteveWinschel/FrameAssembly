//! Internet Control Message Protocol (`icmp`, RFC 792 / RFC 4443) parser for FrameAssembly.
//!
//! This module implements the winnow parser combinator for IPv4 `icmp` and IPv6 `ICMPv6` diagnostic
//! and control messages. It parses symbolic message types (`echorequest`, `echoreply`,
//! `destunreach`, `timeexceeded`, `redirect`), numeric type and code overrides (`type`, `code`),
//! echo identifier and sequence numbers (`id`, `seq`), and redirect gateway addresses (`gateway`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_u16, parse_u32, tag};

/// Parses an ICMP protocol declaration or message field.
pub(crate) fn parse_icmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("icmp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Icmp, (s.start, s.len()))),
            tag(Token::Kw("echorequest")).map(|(_, s)| {
                ParsedField::IcmpTypeChoice(IcmpTypeChoice::EchoRequest, (s.start, s.len()))
            }),
            tag(Token::Kw("echoreply")).map(|(_, s)| {
                ParsedField::IcmpTypeChoice(IcmpTypeChoice::EchoReply, (s.start, s.len()))
            }),
            tag(Token::Kw("destunreach")).map(|(_, s)| {
                ParsedField::IcmpTypeChoice(IcmpTypeChoice::DestUnreach, (s.start, s.len()))
            }),
            tag(Token::Kw("timeexceeded")).map(|(_, s)| {
                ParsedField::IcmpTypeChoice(IcmpTypeChoice::TimeExceeded, (s.start, s.len()))
            }),
            tag(Token::Kw("redirect")).map(|(_, s)| {
                ParsedField::IcmpTypeChoice(IcmpTypeChoice::Redirect, (s.start, s.len()))
            }),
        )),
        alt((
            (tag(Token::Kw("gateway")), cut_err(parse_ip))
                .map(|((_, s), v)| ParsedField::Gateway(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("type")), parse_u32).map(|((_, s), v)| {
                ParsedField::L7U32Field("ICMP_TYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("code")), parse_u32)
                .map(|((_, s), v)| ParsedField::L7U32Field("CODE", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("id")), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::IcmpId(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("seq")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::Seq(v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
