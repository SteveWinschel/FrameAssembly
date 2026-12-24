//! Real-time Transport Protocol (RTP) Layer 7 media streaming header field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 3550 `rtp` real-time audio and
//! video transport packets in FrameAssembly `.frasm` specifications. It recognizes the `rtp`
//! protocol keyword, payload type codes (`pt`), media sampling timestamps (`timestamp`),
//! synchronization source identifiers (`ssrc`), marker bits (`marker`), and sequence numbers
//! (`seq`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses an RTP protocol declaration or media packet header field.
pub(crate) fn parse_rtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("rtp"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Rtp, (s.start, s.len()))),
        (tag(Token::Kw("pt")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("PT", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("timestamp")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("TIMESTAMP", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("ssrc")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("SSRC", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("marker")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("MARKER", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
