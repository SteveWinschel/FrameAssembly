//! Cisco NetFlow v5 Layer 7 network flow telemetry protocol field parser.
//!
//! This module implements the `winnow` parser combinator for Cisco `netflow` v5 flow export
//! datagrams in FrameAssembly `.frasm` specifications. It recognizes the `netflow` protocol
//! keyword, flow source and destination IPv4 addresses (`srcip`, `dstip`), IP protocol numbers
//! (`proto`), packet counters (`packets`), and byte counters (`octets`), while `srcport` and
//! `dstport` are populated through universal modifier dispatch.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_u32, tag};

/// Parses a NetFlow protocol declaration or flow telemetry field.
pub(crate) fn parse_netflow_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("netflow"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Netflow, (s.start, s.len()))),
        (tag(Token::Kw("srcip")), cut_err(parse_ip))
            .map(|((_, s), v)| ParsedField::L7IpField("SRCIP", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("dstip")), cut_err(parse_ip))
            .map(|((_, s), v)| ParsedField::L7IpField("DSTIP", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("proto")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("PROTO", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("packets")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("PACKETS", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("octets")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("OCTETS", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
