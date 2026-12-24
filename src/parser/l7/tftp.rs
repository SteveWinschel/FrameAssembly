//! Trivial File Transfer Protocol (TFTP) Layer 7 file transfer field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 1350 `tftp` read/write requests,
//! data blocks, acknowledgments, and error packets in FrameAssembly `.frasm` specifications. It
//! recognizes the `tftp` protocol keyword, packet type flags (`rrq`, `wrq`, `data`, `ack`, `err`,
//! `error`), target filenames (`filename`), transfer modes (`mode`, e.g., `"octet"` or
//! `"netascii"`), block numbers (`block`), error codes (`errcode`), and error message strings
//! (`errmsg`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses a TFTP protocol declaration or transfer parameter field.
pub(crate) fn parse_tftp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("tftp"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Tftp, (s.start, s.len()))),
            tag(Token::Kw("rrq")).map(|(_, s)| ParsedField::L7Flag("RRQ", (s.start, s.len()))),
            tag(Token::Kw("wrq")).map(|(_, s)| ParsedField::L7Flag("WRQ", (s.start, s.len()))),
            tag(Token::Kw("data")).map(|(_, s)| ParsedField::L7Flag("DATA", (s.start, s.len()))),
            tag(Token::Kw("ack")).map(|(_, s)| ParsedField::L7Flag("ACK", (s.start, s.len()))),
            tag(Token::Kw("err")).map(|(_, s)| ParsedField::L7Flag("ERR", (s.start, s.len()))),
            tag(Token::Kw("error")).map(|(_, s)| ParsedField::L7Flag("ERROR", (s.start, s.len()))),
        )),
        alt((
            (tag(Token::Kw("filename")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("FILENAME", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("mode")), parse_str_val).map(|((_, s), v)| {
                ParsedField::L7StringField("MODE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("block")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("BLOCK", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("errcode")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("ERRCODE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("errmsg")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("ERRMSG", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
