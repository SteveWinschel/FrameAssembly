//! Dynamic Host Configuration Protocol (DHCPv4 and DHCPv6) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 2131 DHCPv4 and RFC 8415 DHCPv6
//! (`dhcp`) frames in FrameAssembly `.frasm` specifications. It recognizes the `dhcp` protocol
//! keyword, message type flags (`discover`, `solicit`, `offer`, `advertise`, `request`, `ack`,
//! `reply`, `release`), transaction IDs (`xid`), client/your/server IP addresses (`ciaddr`,
//! `yiaddr`, `siaddr`), client hardware MACs (`chaddr`), and DHCP options (`hostname`,
//! `dnsserver`, `router`, `subnetmask`, `leasetime`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_mac, parse_str_val, parse_u32, tag};

/// Parses a DHCP protocol declaration or configuration option field.
pub(crate) fn parse_dhcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("dhcp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Dhcp, (s.start, s.len()))),
            tag(Token::Kw("discover"))
                .map(|(_, s)| ParsedField::L7Flag("DISCOVER", (s.start, s.len()))),
            tag(Token::Kw("solicit"))
                .map(|(_, s)| ParsedField::L7Flag("SOLICIT", (s.start, s.len()))),
            tag(Token::Kw("offer")).map(|(_, s)| ParsedField::L7Flag("OFFER", (s.start, s.len()))),
            tag(Token::Kw("advertise"))
                .map(|(_, s)| ParsedField::L7Flag("ADVERTISE", (s.start, s.len()))),
            tag(Token::Kw("request"))
                .map(|(_, s)| ParsedField::L7Flag("REQUEST", (s.start, s.len()))),
            tag(Token::Kw("ack")).map(|(_, s)| ParsedField::L7Flag("ACK", (s.start, s.len()))),
            tag(Token::Kw("reply")).map(|(_, s)| ParsedField::L7Flag("REPLY", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("release"))
                .map(|(_, s)| ParsedField::L7Flag("RELEASE", (s.start, s.len()))),
            (tag(Token::Kw("xid")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::Xid(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("ciaddr")), cut_err(parse_ip))
                .map(|((_, s), v)| ParsedField::L7IpField("CIADDR", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("yiaddr")), cut_err(parse_ip))
                .map(|((_, s), v)| ParsedField::L7IpField("YIADDR", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("siaddr")), cut_err(parse_ip))
                .map(|((_, s), v)| ParsedField::L7IpField("SIADDR", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("chaddr")), cut_err(parse_mac)).map(|((_, s), v)| {
                ParsedField::L7MacField("CHADDR", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("hostname")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("HOSTNAME", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("dnsserver")), cut_err(parse_ip)).map(|((_, s), v)| {
                ParsedField::L7IpField("DNS_SERVER", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("router")), cut_err(parse_ip))
                .map(|((_, s), v)| ParsedField::L7IpField("ROUTER", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("subnetmask")), cut_err(parse_ip)).map(|((_, s), v)| {
                ParsedField::L7IpField("SUBNET_MASK", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("leasetime")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("LEASE_TIME", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
