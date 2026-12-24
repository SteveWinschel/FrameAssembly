//! Network File System (NFSv3 and NFSv4) Layer 7 ONC RPC file system field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 1813 (`nfs` v3) and RFC 7530
//! (`nfs` v4) remote procedure call frames in FrameAssembly `.frasm` specifications. It recognizes
//! the `nfs` protocol keyword, RPC transaction IDs (`xid`), NFS protocol versions (`vers`),
//! procedure names (`proc` and shorthand `compound`), NFSv4 compound tags (`tag`), and exported
//! file system paths (`path`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u32, tag};

/// Parses an NFS protocol declaration or RPC procedure field.
pub(crate) fn parse_nfs_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("nfs"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Nfs, (s.start, s.len()))),
        tag(Token::Kw("compound"))
            .map(|(_, s)| ParsedField::L7StringField("PROC", "COMPOUND", (s.start, s.len()))),
        (tag(Token::Kw("xid")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::Xid(v, (s.start, s.end - s.start))),
        (tag(Token::Kw("vers")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("VERS", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("proc")), cut_err(parse_any_str))
            .map(|((_, s), v)| ParsedField::L7StringField("PROC", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("tag")), parse_str_val)
            .map(|((_, s), v)| ParsedField::TagVal(None, Some(v), (s.start, s.end - s.start))),
        (tag(Token::Kw("path")), cut_err(parse_str_val))
            .map(|((_, s), v)| ParsedField::L7StringField("PATH", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
