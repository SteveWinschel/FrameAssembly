//! RPKI to Router Protocol (`rpkirtr`, RFC 6810 / RFC 8210) parser for FrameAssembly.
//!
//! This module implements the `winnow` parser combinator for RPKI-RTR cache synchronization PDUs
//! carried over TCP port `323`. It parses the `rpkirtr` protocol keyword, all standard PDU types
//! (`serialnotify`, `serialquery`, `resetquery`, `cacheresponse`, `ipv4prefix`, `ipv6prefix`,
//! `endofdata`, `cachereset`, `errorreport`), `version`, `sessionid`, `serial`, `announce`,
//! `withdraw`, `flags`, CIDR `prefix`, `maxlen`, `asn`, `refresh`/`retry`/`expire` intervals,
//! and `errcode`/`errmsg` diagnostic attributes.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{
    ParsedField, Stream, parse_any_str, parse_str_val, parse_u8, parse_u16, parse_u32, tag,
};

/// Parses an RPKI-RTR PDU type keyword.
fn parse_rpkirtr_type<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("serialnotify")).map(|(_, s)| {
                ParsedField::L7StringField("RPKIRTR_TYPE", "SERIALNOTIFY", (s.start, s.len()))
            }),
            tag(Token::Kw("serialquery")).map(|(_, s)| {
                ParsedField::L7StringField("RPKIRTR_TYPE", "SERIALQUERY", (s.start, s.len()))
            }),
            tag(Token::Kw("resetquery")).map(|(_, s)| {
                ParsedField::L7StringField("RPKIRTR_TYPE", "RESETQUERY", (s.start, s.len()))
            }),
            tag(Token::Kw("cacheresponse")).map(|(_, s)| {
                ParsedField::L7StringField("RPKIRTR_TYPE", "CACHERESPONSE", (s.start, s.len()))
            }),
            tag(Token::Kw("ipv4prefix")).map(|(_, s)| {
                ParsedField::L7StringField("RPKIRTR_TYPE", "IPV4PREFIX", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Kw("ipv6prefix")).map(|(_, s)| {
                ParsedField::L7StringField("RPKIRTR_TYPE", "IPV6PREFIX", (s.start, s.len()))
            }),
            tag(Token::Kw("endofdata")).map(|(_, s)| {
                ParsedField::L7StringField("RPKIRTR_TYPE", "ENDOFDATA", (s.start, s.len()))
            }),
            tag(Token::Kw("cachereset")).map(|(_, s)| {
                ParsedField::L7StringField("RPKIRTR_TYPE", "CACHERESET", (s.start, s.len()))
            }),
            tag(Token::Kw("errorreport")).map(|(_, s)| {
                ParsedField::L7StringField("RPKIRTR_TYPE", "ERRORREPORT", (s.start, s.len()))
            }),
        )),
    ))
    .parse_next(input)
}

/// Parses an RPKI-RTR protocol declaration or PDU field.
pub(crate) fn parse_rpkirtr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("rpkirtr"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Rpkirtr, (s.start, s.len()))),
            parse_rpkirtr_type,
            (tag(Token::Kw("version")), parse_u8)
                .map(|((_, s), v)| ParsedField::VersionByte(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("sessionid")), parse_u16).map(|((_, s), v)| {
                ParsedField::L7U32Field(
                    "RPKIRTR_SESSION_ID",
                    u32::from(v),
                    (s.start, s.end - s.start),
                )
            }),
            (tag(Token::Kw("serial")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("RPKIRTR_SERIAL", v, (s.start, s.end - s.start))
            }),
            tag(Token::Kw("announce")).map(|(_, s)| ParsedField::FlagsByte(1, (s.start, s.len()))),
            tag(Token::Kw("withdraw")).map(|(_, s)| ParsedField::FlagsByte(0, (s.start, s.len()))),
        )),
        alt((
            (tag(Token::Kw("flags")), parse_u8)
                .map(|((_, s), v)| ParsedField::FlagsByte(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("prefix")), parse_any_str).map(|((_, s), v)| {
                ParsedField::PrefixVal(None, Some(v), (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("maxlen")), cut_err(parse_u8)).map(|((_, s), v)| {
                ParsedField::L7U32Field("RPKIRTR_MAX_LEN", u32::from(v), (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("asn")), parse_u32)
                .map(|((_, s), v)| ParsedField::Asn(v, (s.start, s.end - s.start))),
            (tag(Token::Kw("refresh")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("RPKIRTR_REFRESH", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("retry")), parse_u32).map(|((_, s), v)| {
                ParsedField::L7U32Field("RPKIRTR_RETRY", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("expire")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("RPKIRTR_EXPIRE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("errcode")), parse_u16).map(|((_, s), v)| {
                ParsedField::L7U32Field("ERRCODE", u32::from(v), (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("errmsg")), parse_str_val).map(|((_, s), v)| {
                ParsedField::L7StringField("ERRMSG", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
