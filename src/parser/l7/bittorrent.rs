//! BitTorrent Peer Wire Protocol (BEP 3) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for `bittorrent` statements in
//! FrameAssembly `.frasm` specifications. It recognizes the `bittorrent` protocol keyword, all
//! supported peer-wire PDU keywords (`handshake`, `keepalive`, `choke`, `unchoke`, `interested`,
//! `have`, `request`, `piece`), 20-byte hex-encoded `infohash` and `peerid` identifiers, and the
//! 32-bit `pieceindex` selector.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;
use winnow::token::any;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u32, tag};

/// Parses a hex identifier value (quoted `"1122..."`, unquoted ident, or `0x...` number).
fn parse_bt_hex<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<&'a str> {
    let raw = alt((
        parse_any_str,
        any.verify_map(|(t, _, _): (Token<'a>, _, _)| match t {
            Token::Number(s) => Some(s),
            _ => None,
        }),
    ))
    .parse_next(input)?;
    let hex = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if hex.is_empty()
        || !hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'-')
    {
        return Err(winnow::error::ErrMode::Backtrack(
            winnow::error::ContextError::new(),
        ));
    }
    Ok(raw)
}

/// Parses a BitTorrent protocol declaration or peer-wire PDU field from a token stream.
pub(crate) fn parse_bittorrent_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("bittorrent"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Bittorrent, (s.start, s.len()))),
            tag(Token::Kw("handshake")).map(|(_, s)| {
                ParsedField::L7StringField("BITTORRENT_MSG_TYPE", "handshake", (s.start, s.len()))
            }),
            tag(Token::Kw("keepalive")).map(|(_, s)| {
                ParsedField::L7StringField("BITTORRENT_MSG_TYPE", "keepalive", (s.start, s.len()))
            }),
            tag(Token::Kw("choke")).map(|(_, s)| {
                ParsedField::L7StringField("BITTORRENT_MSG_TYPE", "choke", (s.start, s.len()))
            }),
            tag(Token::Kw("unchoke")).map(|(_, s)| {
                ParsedField::L7StringField("BITTORRENT_MSG_TYPE", "unchoke", (s.start, s.len()))
            }),
            tag(Token::Kw("interested")).map(|(_, s)| {
                ParsedField::L7StringField("BITTORRENT_MSG_TYPE", "interested", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Kw("have")).map(|(_, s)| {
                ParsedField::L7StringField("BITTORRENT_MSG_TYPE", "have", (s.start, s.len()))
            }),
            tag(Token::Kw("request")).map(|(_, s)| {
                ParsedField::L7StringField("BITTORRENT_MSG_TYPE", "request", (s.start, s.len()))
            }),
            tag(Token::Kw("piece")).map(|(_, s)| {
                ParsedField::L7StringField("BITTORRENT_MSG_TYPE", "piece", (s.start, s.len()))
            }),
            (tag(Token::Kw("infohash")), cut_err(parse_bt_hex)).map(|((_, s), v)| {
                ParsedField::L7StringField("BITTORRENT_INFO_HASH", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("peerid")), cut_err(parse_bt_hex)).map(|((_, s), v)| {
                ParsedField::L7StringField("BITTORRENT_PEER_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("pieceindex")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("BITTORRENT_PIECE_INDEX", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
