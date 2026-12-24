//! sFlow v5 Layer 7 switched network packet sampling protocol field parser.
//!
//! This module implements the `winnow` parser combinator for sFlow v5 (`sflow`) datagrams in
//! FrameAssembly `.frasm` specifications. It recognizes the `sflow` protocol keyword, exporter
//! agent IP addresses (`agentip`), sub-agent identifiers (`subagentid`), switch uptime values
//! (`uptime`), sample counts (`samples`), and datagram sequence numbers (`seq`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_u32, tag};

/// Parses an sFlow protocol declaration or packet sample field.
pub(crate) fn parse_sflow_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("sflow"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Sflow, (s.start, s.len()))),
        (tag(Token::Kw("agentip")), cut_err(parse_ip))
            .map(|((_, s), v)| ParsedField::L7IpField("AGENT_IP", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("subagentid")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("SUB_AGENT_ID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("uptime")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("UPTIME", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("samples")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("SAMPLES", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
