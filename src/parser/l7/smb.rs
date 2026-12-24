//! Server Message Block (SMB2 and SMB3) Layer 7 file sharing protocol field parser.
//!
//! This module implements the `winnow` parser combinator for MS-SMB2 (`smb`) network file sharing
//! packets in FrameAssembly `.frasm` specifications. It recognizes the `smb` protocol keyword,
//! shorthand command tokens (`negotiate`, `sessionsetup`, `treeconnect`, `create`,
//! `treedisconnect`), explicit `command` names, NTSTATUS codes (`status`), tree IDs (`treeid`),
//! 64-bit session IDs (`sessionid`), message sequence numbers (`msgid`), UNC shares (`share`),
//! and target file names (`filename`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u32, parse_u64, tag};

/// Parses an SMB protocol declaration or file sharing command field.
pub(crate) fn parse_smb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("smb"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Smb, (s.start, s.len()))),
            tag(Token::Kw("negotiate")).map(|(_, s)| {
                ParsedField::L7StringField("COMMAND", "NEGOTIATE", (s.start, s.len()))
            }),
            tag(Token::Kw("sessionsetup")).map(|(_, s)| {
                ParsedField::L7StringField("COMMAND", "SESSION_SETUP", (s.start, s.len()))
            }),
            tag(Token::Kw("treeconnect")).map(|(_, s)| {
                ParsedField::L7StringField("COMMAND", "TREE_CONNECT", (s.start, s.len()))
            }),
            tag(Token::Kw("create"))
                .map(|(_, s)| ParsedField::L7StringField("COMMAND", "CREATE", (s.start, s.len()))),
            tag(Token::Kw("treedisconnect")).map(|(_, s)| {
                ParsedField::L7StringField("COMMAND", "TREE_DISCONNECT", (s.start, s.len()))
            }),
        )),
        alt((
            (tag(Token::Kw("command")), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("COMMAND", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("status")), parse_u32).map(|((_, s), v)| {
                ParsedField::L7U32Field("STATUS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("treeid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("TREE_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("sessionid")), cut_err(parse_u64)).map(|((_, s), v)| {
                ParsedField::L7U64Field("SESSION_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("msgid")), parse_u64)
                .map(|((_, s), v)| ParsedField::L7U64Field("MSGID", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("share")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("SHARE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("filename")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("FILENAME", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
