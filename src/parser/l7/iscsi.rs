//! Internet Small Computer Systems Interface (iSCSI, RFC 7143) Layer 7 storage field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 7143 `iscsi` block storage
//! session and SCSI command PDUs in FrameAssembly `.frasm` specifications. It recognizes the
//! `iscsi` protocol keyword, PDU command shorthands (`login`, `logout`, `read`, `write`, `nop`,
//! `response`, `data`, `text`), explicit `cmd` and `opcode` overrides, IQN names (`initiator`,
//! `target`), `lun`, Initiator Task Tags (`itt`), sequence numbers (`cmdsn`, `statsn`), SCSI
//! `status`, BHS `flags`, and block/buffer `offset`.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u32, tag};

/// Parses an iSCSI protocol declaration or Basic Header Segment (BHS) field.
pub(crate) fn parse_iscsi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("iscsi"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Iscsi, (s.start, s.len()))),
            tag(Token::Kw("login"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "LOGIN", (s.start, s.len()))),
            tag(Token::Kw("logout"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "LOGOUT", (s.start, s.len()))),
            tag(Token::Kw("read"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "READ", (s.start, s.len()))),
            tag(Token::Kw("write"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "WRITE", (s.start, s.len()))),
            tag(Token::Kw("nop"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "NOP", (s.start, s.len()))),
            tag(Token::Kw("response"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "RESPONSE", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("data"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "DATA", (s.start, s.len()))),
            tag(Token::Kw("text"))
                .map(|(_, s)| ParsedField::L7StringField("CMD", "TEXT", (s.start, s.len()))),
            (tag(Token::Kw("cmd")), parse_any_str).map(|((_, s), v)| {
                ParsedField::L7StringField("CMD", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("opcode")), parse_u32).map(|((_, s), v)| {
                ParsedField::L7U32Field("OPCODE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("initiator")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("INITIATOR", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("target")), parse_str_val).map(|((_, s), v)| {
                ParsedField::L7StringField("ISCSI_TARGET", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("lun")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("LUN", v, (s.start, s.end - s.start))),
        )),
        alt((
            (tag(Token::Kw("itt")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("ITT", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("cmdsn")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("CMDSN", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("statsn")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("STATSN", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("status")), parse_u32).map(|((_, s), v)| {
                ParsedField::L7U32Field("STATUS", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("flags")), parse_u32)
                .map(|((_, s), v)| ParsedField::L7U32Field("FLAGS", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("offset")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("OFFSET", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
