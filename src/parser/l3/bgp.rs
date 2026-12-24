//! Border Gateway Protocol v4 (`bgp`, RFC 4271) exterior routing protocol parser.
//!
//! This module implements the winnow parser combinator for `bgp` inter-domain routing messages
//! over TCP port 179. It parses BGP message types (`open`, `update`, `notification`, `keepalive`),
//! Autonomous System Numbers (`asn`), hold timers (`holdtime`), router identifiers (`bgpid`),
//! Network Layer Reachability Information prefixes (`prefix` or `nlri`), `nexthop` addresses,
//! withdrawn prefixes (`withdraw`), and RFC 1997 `community` tags.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;
use winnow::token::any;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{
    ParsedField, Stream, parse_any_str, parse_ip, parse_raw_string_lit, parse_u16, parse_u32, tag,
};

/// Parses a BGP CIDR prefix or community argument without consuming built-in protocol keywords.
fn parse_bgp_arg<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<&'a str> {
    alt((
        parse_raw_string_lit,
        any.verify_map(|(t, _, _)| match t {
            Token::Ident(s) | Token::IpAddress(s) | Token::OidStr(s) | Token::Number(s) => Some(s),
            _ => None,
        }),
    ))
    .parse_next(input)
}

/// Parses a BGP protocol declaration or message field.
pub(crate) fn parse_bgp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("bgp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Bgp, (s.start, s.len()))),
            tag(Token::Kw("open"))
                .map(|(_, s)| ParsedField::BgpType(BgpType::Open, (s.start, s.len()))),
            tag(Token::Kw("update"))
                .map(|(_, s)| ParsedField::BgpType(BgpType::Update, (s.start, s.len()))),
            tag(Token::Kw("notification"))
                .map(|(_, s)| ParsedField::BgpType(BgpType::Notification, (s.start, s.len()))),
            tag(Token::Kw("keepalive"))
                .map(|(_, s)| ParsedField::BgpType(BgpType::Keepalive, (s.start, s.len()))),
        )),
        alt((
            (tag(Token::Kw("asn")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::Asn(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("holdtime")), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::HoldTime(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("bgpid")), cut_err(parse_ip))
                .map(|((_, s), v)| ParsedField::BgpId(v, (s.start, s.end - s.start))),
            (
                alt((tag(Token::Kw("prefix")), tag(Token::Kw("nlri")))),
                parse_any_str,
            )
                .map(|((_, s), v)| {
                    ParsedField::PrefixVal(None, Some(v), (s.start, s.end - s.start))
                }),
            (tag(Token::Kw("nexthop")), cut_err(parse_ip))
                .map(|((_, s), v)| ParsedField::NextHop(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("withdraw")), parse_bgp_arg).map(|((_, s), v)| {
                ParsedField::L7StringField("BGP_WITHDRAW", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("community")), parse_bgp_arg)
                .map(|((_, s), v)| ParsedField::Community(v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
