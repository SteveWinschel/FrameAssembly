//! Address Resolution Protocol (`arp`, RFC 826) field parser for FrameAssembly.
//!
//! This module implements the winnow parser combinator for `arp` frame statements and modifiers.
//! It supports `request`, `reply`, and `gratuitous` (`garp`) operation codes alongside sender
//! hardware address (`sha`/`sendermac`), sender protocol address (`spa`/`senderip`), target
//! hardware address (`tha`/`targetmac`), and target protocol address (`tpa`/`targetip`) overrides.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_mac, tag};

/// Parses an ARP protocol declaration or field.
pub(crate) fn parse_arp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("arp"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Arp, (s.start, s.len()))),
        tag(Token::Kw("request"))
            .map(|(_, s)| ParsedField::ArpOpcode(ArpOpcode::Request, (s.start, s.len()))),
        tag(Token::Kw("reply"))
            .map(|(_, s)| ParsedField::ArpOpcode(ArpOpcode::Reply, (s.start, s.len()))),
        alt((tag(Token::Kw("gratuitous")), tag(Token::Kw("garp"))))
            .map(|(_, s)| ParsedField::Gratuitous((s.start, s.len()))),
        (
            alt((tag(Token::Kw("sha")), tag(Token::Kw("sendermac")))),
            cut_err(parse_mac),
        )
            .map(|((_, s), v)| ParsedField::Sha(v, (s.start, s.end - s.start))),
        (
            alt((tag(Token::Kw("spa")), tag(Token::Kw("senderip")))),
            cut_err(parse_ip),
        )
            .map(|((_, s), v)| ParsedField::Spa(v, (s.start, s.end - s.start))),
        (
            alt((tag(Token::Kw("tha")), tag(Token::Kw("targetmac")))),
            cut_err(parse_mac),
        )
            .map(|((_, s), v)| ParsedField::Tha(v, (s.start, s.end - s.start))),
        (
            alt((tag(Token::Kw("tpa")), tag(Token::Kw("targetip")))),
            cut_err(parse_ip),
        )
            .map(|((_, s), v)| ParsedField::Tpa(v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
