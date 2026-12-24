//! Multicast DNS (mDNS) Layer 7 service discovery protocol field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 6762 / RFC 6891 Multicast DNS
//! (`mdns`) messages in FrameAssembly `.frasm` specifications. It recognizes the `mdns` protocol
//! keyword, `query` and `response` flags, transaction identifiers (`txid`), raw header `flags`,
//! multicast service query names (`qname`), record types (`qtype` including `SOA`/`SRV`), single
//! or repeated resource data (`rdata`), response status codes (`rcode`), answer time-to-live
//! intervals (`ansttl`), and EDNS0 OPT attributes (`edns0`, `udpsize`, `dobit`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u16, parse_u32, tag};

/// Parses an mDNS protocol declaration or service discovery field.
pub(crate) fn parse_mdns_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("mdns"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Mdns, (s.start, s.len()))),
            (tag(Token::Kw("txid")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("TXID", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("flags")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("FLAGS", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("qname")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("QNAME", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("qtype")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("QTYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("rdata")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("RDATA", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("rcode")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("RCODE", v, (s.start, s.end - s.start))),
        )),
        alt((
            (tag(Token::Kw("ansttl")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("ANS_TTL", v, (s.start, s.end - s.start))
            }),
            tag(Token::Kw("query")).map(|(_, s)| ParsedField::L7Flag("QUERY", (s.start, s.len()))),
            tag(Token::Kw("response"))
                .map(|(_, s)| ParsedField::L7Flag("RESPONSE", (s.start, s.len()))),
            tag(Token::Kw("edns0")).map(|(_, s)| ParsedField::L7Flag("EDNS0", (s.start, s.len()))),
            (tag(Token::Kw("udpsize")), cut_err(parse_u16)).map(|((_, s), v)| {
                ParsedField::L7U32Field("UDP_SIZE", u32::from(v), (s.start, s.end - s.start))
            }),
            tag(Token::Kw("dobit")).map(|(_, s)| ParsedField::L7Flag("DO_BIT", (s.start, s.len()))),
        )),
    ))
    .parse_next(input)
}
