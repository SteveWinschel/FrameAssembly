//! Secure Shell (SSH-2) Layer 7 transport and key exchange protocol field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 4253 `ssh` version banners and
//! binary packet protocol messages in FrameAssembly `.frasm` specifications. It recognizes the
//! `ssh` protocol keyword, version identification strings (`banner`), key exchange flags
//! (`kexinit`, `newkeys`), explicit SSH message type numbers (`msgcode`), and 16-byte key
//! exchange cookies (`cookie`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u32, tag};

/// Parses an SSH protocol declaration or handshake field.
pub(crate) fn parse_ssh_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("ssh"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Ssh, (s.start, s.len()))),
        (tag(Token::Kw("banner")), cut_err(parse_str_val))
            .map(|((_, s), v)| ParsedField::L7StringField("BANNER", v, (s.start, s.end - s.start))),
        tag(Token::Kw("kexinit")).map(|(_, s)| ParsedField::L7Flag("KEXINIT", (s.start, s.len()))),
        tag(Token::Kw("newkeys")).map(|(_, s)| ParsedField::L7Flag("NEWKEYS", (s.start, s.len()))),
        (tag(Token::Kw("msgcode")), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::L7U32Field("MSG_CODE", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("cookie")), parse_str_val)
            .map(|((_, s), v)| ParsedField::L7StringField("COOKIE", v, (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}
