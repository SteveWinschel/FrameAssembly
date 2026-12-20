//! Layer 4 parser combinators for Datagram Congestion Control Protocol (`dccp`, RFC 4340).
//!
//! Parses standalone `dccp` protocol declarations alongside all ten RFC 4340 packet type keywords
//! (`request`, `response`, `data`, `ack`, `dataack`, `closereq`, `close`, `reset`, `sync`,
//! `syncack`), 32-bit `servicecode`, 48-bit `seq` and `acknum` sequence fields (`u64`), 4-bit
//! `ccval` and `cscov` fields, and 8-bit `resetcode`. Common fields such as `srcport`, `dstport`,
//! `badchecksum`, `payload`, `hexpayload`, and `comment` are handled by universal L4 combinators.

use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::{DccpType, Protocol};
use crate::lexer::Token;
use crate::parser::fields::ParsedField;
use crate::parser::{PResult, Stream, parse_u8, parse_u32, parse_u64, tag};

/// Parses DCCP packet type keywords (`request`, `response`, `data`, `ack`, `dataack`, `closereq`, `close`, `reset`, `sync`, `syncack`).
fn parse_dccp_type_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Request)
                .map(|(_, s)| ParsedField::DccpType(DccpType::Request, (s.start, s.len()))),
            tag(Token::Response)
                .map(|(_, s)| ParsedField::DccpType(DccpType::Response, (s.start, s.len()))),
            tag(Token::Data)
                .map(|(_, s)| ParsedField::DccpType(DccpType::Data, (s.start, s.len()))),
            tag(Token::Ack).map(|(_, s)| ParsedField::DccpType(DccpType::Ack, (s.start, s.len()))),
            tag(Token::DataAck)
                .map(|(_, s)| ParsedField::DccpType(DccpType::DataAck, (s.start, s.len()))),
        )),
        alt((
            tag(Token::CloseReq)
                .map(|(_, s)| ParsedField::DccpType(DccpType::CloseReq, (s.start, s.len()))),
            tag(Token::Close)
                .map(|(_, s)| ParsedField::DccpType(DccpType::Close, (s.start, s.len()))),
            tag(Token::Reset)
                .map(|(_, s)| ParsedField::DccpType(DccpType::Reset, (s.start, s.len()))),
            tag(Token::Sync)
                .map(|(_, s)| ParsedField::DccpType(DccpType::Sync, (s.start, s.len()))),
            tag(Token::SyncAck)
                .map(|(_, s)| ParsedField::DccpType(DccpType::SyncAck, (s.start, s.len()))),
        )),
    ))
    .parse_next(input)
}

/// Parses a single DCCP-specific keyword or header field modifier after `dccp`.
pub(crate) fn parse_dccp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Dccp).map(|(_, s)| ParsedField::Protocol(Protocol::Dccp, (s.start, s.len()))),
        parse_dccp_type_field,
        (tag(Token::ServiceCode), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::DccpServiceCode(v, (s.start, s.len()))),
        (tag(Token::Seq), cut_err(parse_u64))
            .map(|((_, s), v)| ParsedField::DccpSeq(v, (s.start, s.len()))),
        (tag(Token::AckNum), cut_err(parse_u64))
            .map(|((_, s), v)| ParsedField::DccpAckNum(v, (s.start, s.len()))),
        (tag(Token::CcVal), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::DccpCcVal(v, (s.start, s.len()))),
        (tag(Token::CsCov), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::DccpCsCov(v, (s.start, s.len()))),
        (tag(Token::ResetCode), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::DccpResetCode(v, (s.start, s.len()))),
    ))
    .parse_next(input)
}
