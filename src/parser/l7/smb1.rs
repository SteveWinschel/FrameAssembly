//! Server Message Block Version 1 / CIFS (`smb1`, MS-CIFS) Layer 7 field parser.
//!
//! Implements the `winnow` parser combinator for legacy SMBv1 / CIFS (`smb1`) packets carried
//! over TCP ports `445` and `139` in FrameAssembly `.frasm` specifications. Parses the `smb1`
//! protocol keyword, command shorthands (`negotiate`, `sessionsetup`, `treeconnect`, `echo`,
//! `trans2`), `response` direction flag, `ntstatus`, `tid`, `uid`, `mid`, and Negotiate
//! `dialect` modifiers.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses an SMBv1 (`smb1`) protocol declaration or CIFS header modifier.
pub(crate) fn parse_smb1_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Smb1)
                .map(|(_, s)| ParsedField::Protocol(Protocol::Smb1, (s.start, s.len()))),
            tag(Token::Negotiate).map(|(_, s)| {
                ParsedField::L7StringField("SMB1_CMD", "negotiate", (s.start, s.len()))
            }),
            tag(Token::SessionSetup).map(|(_, s)| {
                ParsedField::L7StringField("SMB1_CMD", "sessionsetup", (s.start, s.len()))
            }),
            tag(Token::TreeConnect).map(|(_, s)| {
                ParsedField::L7StringField("SMB1_CMD", "treeconnect", (s.start, s.len()))
            }),
            tag(Token::Echo)
                .map(|(_, s)| ParsedField::L7StringField("SMB1_CMD", "echo", (s.start, s.len()))),
            tag(Token::Trans2)
                .map(|(_, s)| ParsedField::L7StringField("SMB1_CMD", "trans2", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Response)
                .map(|(_, s)| ParsedField::L7Flag("SMB1_RESPONSE", (s.start, s.len()))),
            (tag(Token::NtStatus), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SMB1_NTSTATUS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Tid), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SMB1_TID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Uid), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SMB1_UID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Mid), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SMB1_MID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Dialect), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("SMB1_DIALECT", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
