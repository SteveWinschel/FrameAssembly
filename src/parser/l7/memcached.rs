//! Memcached Layer 7 distributed memory caching protocol field parser.
//!
//! This module implements the `winnow` parser combinator for `memcached` text and binary protocol
//! frames in FrameAssembly `.frasm` specifications. It recognizes the `memcached` protocol keyword,
//! shorthand `get` and `set` command keywords, explicit `cmd` strings, cache keys (`key`), data
//! payloads (`value`), client-specific flags (`flags`), expiration times (`exptime`), request
//! correlation tokens (`opaque`), and compare-and-swap 64-bit identifiers (`cas`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u32, parse_u64, tag};

/// Parses a Memcached protocol declaration or binary/text command field.
pub(crate) fn parse_memcached_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("memcached"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Memcached, (s.start, s.len()))),
            tag(Token::Kw("get"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "GET", (s.start, s.len()))),
            tag(Token::Kw("set"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "SET", (s.start, s.len()))),
            (tag(Token::Kw("cmd")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("CMD", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("key")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("KEY", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("value")), parse_str_val).map(|((_, s), v)| {
                ParsedField::L7StringField("VALUE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("flags")), parse_u32)
                .map(|((_, s), v)| ParsedField::L7U32Field("FLAGS", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("exptime")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("EXPTIME", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("opcode")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("OPCODE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("opaque")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("OPAQUE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("cas")), cut_err(parse_u64))
                .map(|((_, s), v)| ParsedField::L7U64Field("CAS", v, (s.start, s.end - s.start))),
        )),
    ))
    .parse_next(input)
}
