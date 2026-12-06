//! Layer 4 transport-layer protocol and header modifier parsers for FrameAssembly.
//!
//! This module coordinates syntactic combinators for Layer 4 transport protocols and shared
//! transport modifiers, including Transmission Control Protocol (`tcp`), User Datagram Protocol
//! (`udp`), and Stream Control Transmission Protocol (`sctp`). It also parses universal transport
//! overrides such as source port (`srcport`), destination port (`dstport`), sequence and
//! acknowledgment numbers (`seq`, `acknum`), explicit transport selection (`transport`),
//! Datagram Congestion Control Protocol (`dccp`), and Lightweight UDP (`udplite`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u16, parse_u32, tag};

pub(crate) mod dccp;
pub(crate) mod sctp;
pub(crate) mod tcp;
pub(crate) mod udp;
pub(crate) mod udplite;

pub(crate) use dccp::*;
pub(crate) use sctp::*;
pub(crate) use tcp::*;
pub(crate) use udp::*;
pub(crate) use udplite::*;

/// Parses a Layer 4 protocol or modifier field from a token stream.
pub(crate) fn parse_l4_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        parse_tcp_field,
        parse_udp_field,
        parse_sctp_field,
        parse_dccp_field,
        parse_udplite_field,
        alt((
            (tag(Token::SrcPort), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::SrcPort(v, (s.start, s.end - s.start))),
            (tag(Token::DstPort), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::DstPort(v, (s.start, s.end - s.start))),
            (
                tag(Token::Transport),
                cut_err(alt((
                    tag(Token::Tcp).value(TransportProto::Tcp),
                    tag(Token::Udp).value(TransportProto::Udp),
                    tag(Token::Sctp).value(TransportProto::Sctp),
                    tag(Token::Dccp).value(TransportProto::Dccp),
                    tag(Token::Udplite).value(TransportProto::Udplite),
                ))),
            )
                .map(|((_, s), v)| ParsedField::Transport(v, (s.start, s.end - s.start))),
            (tag(Token::Seq), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::Seq(v, (s.start, s.end - s.start))),
            (tag(Token::AckNum), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::AckNum(v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
