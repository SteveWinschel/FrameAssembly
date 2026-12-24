//! MPLS LSP Ping (RFC 8029) Layer 3 field parser.
//!
//! Implements the `winnow` parser combinator for RFC 8029 Multiprotocol Label Switching (MPLS)
//! LSP Ping (`lspping`) packets carried over UDP port `3503` in FrameAssembly `.frasm`
//! specifications. Recognizes the `lspping` protocol keyword, Echo message direction flags
//! (`request`, `reply`), `replymode`, `returncode`, Sender's `handle`, `seqnum`, and Target
//! FEC Stack prefix (`fec`) modifiers.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_ip, parse_u32, parse_u64, tag};

/// Parses an MPLS LSP Ping (`lspping`) protocol declaration or Echo header modifier.
pub(crate) fn parse_lspping_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("lspping"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Lspping, (s.start, s.len()))),
        tag(Token::Kw("request")).map(|(_, s)| {
            ParsedField::L7StringField("LSPPING_MSG_TYPE", "request", (s.start, s.len()))
        }),
        tag(Token::Kw("reply")).map(|(_, s)| {
            ParsedField::L7StringField("LSPPING_MSG_TYPE", "reply", (s.start, s.len()))
        }),
        (tag(Token::Kw("replymode")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("LSPPING_REPLYMODE", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("returncode")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("LSPPING_RETURNCODE", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("handle")), cut_err(parse_u64)).map(|((_, s), v)| {
            ParsedField::L7U64Field("LSPPING_HANDLE", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("seqnum")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("LSPPING_SEQNUM", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("fec")), cut_err(parse_ip)).map(|((_, s), v)| {
            ParsedField::L7IpField("LSPPING_FEC", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
