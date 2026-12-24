//! ONC-RPC Portmapper / rpcbind v2 (RFC 1833) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for `portmap` statements in FrameAssembly
//! `.frasm` specifications. It recognizes the `portmap` protocol keyword, procedure selectors
//! (`null`, `set`, `unset`, `getport`, `dump`), the `reply` direction selector, ONC-RPC
//! transaction identifiers (`xid`), and `struct mapping` fields (`prog`, `vers`, `prot`, `port`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses a `portmap` protocol declaration or ONC-RPC mapping modifier field.
pub(crate) fn parse_portmap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("portmap"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Portmap, (s.start, s.len()))),
            tag(Token::NullVal).map(|(_, s)| {
                ParsedField::L7StringField("PORTMAP_PROC", "null", (s.start, s.len()))
            }),
            tag(Token::Kw("set")).map(|(_, s)| {
                ParsedField::L7StringField("PORTMAP_PROC", "set", (s.start, s.len()))
            }),
            tag(Token::Kw("unset")).map(|(_, s)| {
                ParsedField::L7StringField("PORTMAP_PROC", "unset", (s.start, s.len()))
            }),
            tag(Token::Kw("getport")).map(|(_, s)| {
                ParsedField::L7StringField("PORTMAP_PROC", "getport", (s.start, s.len()))
            }),
            tag(Token::Kw("dump")).map(|(_, s)| {
                ParsedField::L7StringField("PORTMAP_PROC", "dump", (s.start, s.len()))
            }),
            tag(Token::Kw("reply")).map(|(_, s)| {
                ParsedField::L7StringField("PORTMAP_MSG_TYPE", "reply", (s.start, s.len()))
            }),
        )),
        alt((
            (tag(Token::Kw("xid")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::Xid(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("prog")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("PORTMAP_PROG", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("vers")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("VERS", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("prot")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("PORTMAP_PROT", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("port")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("PORTMAP_PORT", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
