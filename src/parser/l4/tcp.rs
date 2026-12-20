//! Transmission Control Protocol (`tcp`, RFC 9293) header and option parser for FrameAssembly.
//!
//! This module implements the winnow parser combinator for `tcp` segment modifiers, control flags,
//! and RFC 7323 / RFC 2018 TCP header options. It parses receive window size (`win`/`window`),
//! urgent pointer (`urgent`), Maximum Segment Size (`mss`), Window Scale (`wscale`), Selective
//! Selective Acknowledgment Permitted (`sackperm`), SACK blocks (`sackblock <u32> <u32>`),
//! TCP options (`mss`, `wscale`, `sackperm`, `sackblock`, `tsval`, `tsecr`, `tcpmd5`, `tfo`, `tcpao`, `mptcp`),
//! timestamps (`tsval`, `tsecr`), TCP MD5 (`tcpmd5 <hex>`), TCP Fast Open (`tfo <hex>`),
//! TCP Authentication Option (`tcpao <hex>`), Multipath TCP (`mptcp <hex>`), and all 8 control bits.
//! (`syn`, `ack`, `fin`, `rst`, `psh`, `urg`, `ece`, `cwr`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_hex_payload, parse_u8, parse_u16, parse_u32, tag};

/// Parses a TCP protocol declaration, flag, or option field.
pub(crate) fn parse_tcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Tcp).map(|(_, s)| ParsedField::Protocol(Protocol::Tcp, (s.start, s.len()))),
            (tag(Token::Win), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::Win(v, (s.start, s.end - s.start))),
            (tag(Token::Window), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::Win(v, (s.start, s.end - s.start))),
            (tag(Token::Urgent), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::Urgent(v, (s.start, s.end - s.start))),
            (tag(Token::Mss), cut_err(parse_u16))
                .map(|((_, s), v)| ParsedField::Mss(v, (s.start, s.end - s.start))),
        )),
        alt((
            (tag(Token::Wscale), cut_err(parse_u8))
                .map(|((_, s), v)| ParsedField::Wscale(v, (s.start, s.end - s.start))),
            tag(Token::SackPerm).map(|(_, s)| ParsedField::SackPerm((s.start, s.len()))),
            (
                tag(Token::SackBlock),
                cut_err(parse_u32),
                cut_err(parse_u32),
            )
                .map(|((_, s), left, right)| {
                    ParsedField::SackBlock(left, right, (s.start, s.len()))
                }),
            (tag(Token::Tsval), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::Tsval(v, (s.start, s.end - s.start))),
            (tag(Token::Tsecr), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::Tsecr(v, (s.start, s.end - s.start))),
            (tag(Token::TcpMd5), cut_err(parse_hex_payload))
                .map(|((_, s), v)| ParsedField::TcpMd5(v, (s.start, s.len()))),
            (tag(Token::Tfo), cut_err(parse_hex_payload))
                .map(|((_, s), v)| ParsedField::Tfo(v, (s.start, s.len()))),
            (tag(Token::TcpAo), cut_err(parse_hex_payload))
                .map(|((_, s), v)| ParsedField::TcpAo(v, (s.start, s.len()))),
            (tag(Token::Mptcp), cut_err(parse_hex_payload))
                .map(|((_, s), v)| ParsedField::Mptcp(v, (s.start, s.len()))),
        )),
        alt((
            tag(Token::Syn).map(|(_, s)| ParsedField::Flag(TcpFlag::Syn, (s.start, s.len()))),
            tag(Token::Ack).map(|(_, s)| ParsedField::Flag(TcpFlag::Ack, (s.start, s.len()))),
            tag(Token::Fin).map(|(_, s)| ParsedField::Flag(TcpFlag::Fin, (s.start, s.len()))),
            tag(Token::Rst).map(|(_, s)| ParsedField::Flag(TcpFlag::Rst, (s.start, s.len()))),
            tag(Token::Psh).map(|(_, s)| ParsedField::Flag(TcpFlag::Psh, (s.start, s.len()))),
            tag(Token::Urg).map(|(_, s)| ParsedField::Flag(TcpFlag::Urg, (s.start, s.len()))),
            tag(Token::Ece).map(|(_, s)| ParsedField::Flag(TcpFlag::Ece, (s.start, s.len()))),
            tag(Token::Cwr).map(|(_, s)| ParsedField::Flag(TcpFlag::Cwr, (s.start, s.len()))),
        )),
    ))
    .parse_next(input)
}
