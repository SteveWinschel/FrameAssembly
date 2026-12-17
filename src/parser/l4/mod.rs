//! Layer 4 transport-layer protocol and header modifier parsers for FrameAssembly.
//!
//! This module coordinates syntactic combinators for Layer 4 transport protocols and shared
//! transport modifiers, including Transmission Control Protocol (`tcp`), User Datagram Protocol
//! (`udp`), and Stream Control Transmission Protocol (`sctp`). It also parses universal transport
//! overrides such as source port (`srcport`), destination port (`dstport`), sequence and
//! acknowledgment numbers (`seq`, `acknum`), explicit transport selection (`transport`),
//! Datagram Congestion Control Protocol (`dccp`), and Lightweight UDP (`udplite`).

use winnow::ModalResult as PResult;
use winnow::combinator::alt;
use winnow::prelude::*;

use crate::parser::{ParsedField, Stream};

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

/// Parses a Layer 4 protocol-specific field from a token stream (universal L4 headers run first).
pub(crate) fn parse_l4_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        parse_tcp_field,
        parse_udp_field,
        parse_sctp_field,
        parse_dccp_field,
        parse_udplite_field,
    ))
    .parse_next(input)
}
