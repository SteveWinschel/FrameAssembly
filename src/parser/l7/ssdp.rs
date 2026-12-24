//! Simple Service Discovery Protocol (SSDP / UPnP) Layer 7 multicast discovery field parser.
//!
//! This module implements the `winnow` parser combinator for UPnP `ssdp` HTTPU multicast discovery
//! and advertisement datagrams in FrameAssembly `.frasm` specifications. It recognizes the `ssdp`
//! protocol keyword, method flags (`msearch`, `notify`), multicast `hosthdr` addresses, `man`
//! extension headers, maximum wait seconds (`mx`), search targets (`st`), notification types
//! (`nt`, `nts`), unique service names (`usn`), and device description URLs (`location`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses an SSDP protocol declaration or service discovery field.
pub(crate) fn parse_ssdp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("ssdp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Ssdp, (s.start, s.len()))),
            tag(Token::Kw("msearch"))
                .map(|(_, s)| ParsedField::L7Flag("MSEARCH", (s.start, s.len()))),
            tag(Token::Kw("notify"))
                .map(|(_, s)| ParsedField::L7Flag("NOTIFY", (s.start, s.len()))),
            (tag(Token::Kw("hosthdr")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("HOST_HDR", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("man")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("MAN", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("mx")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("MX", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("st")), cut_err(parse_str_val))
                .map(|((_, s), v)| ParsedField::L7StringField("ST", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("nt")), cut_err(parse_str_val))
                .map(|((_, s), v)| ParsedField::L7StringField("NT", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("nts")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("NTS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("usn")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("USN", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("location")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("LOCATION", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
