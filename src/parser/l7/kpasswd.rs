//! Kerberos Set/Change Password Protocol (`kpasswd`, RFC 3244) Layer 7 field parser.
//!
//! Implements the `winnow` parser combinator for RFC 3244 Kerberos Change/Set Password
//! (`kpasswd`) packets over UDP or TCP port `464` in FrameAssembly `.frasm` specifications.
//! Recognizes the `kpasswd` protocol keyword, direction flags (`request`, `reply`), 16-bit
//! `version`, and 16-bit `resultcode` status modifiers.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_u32, tag};

/// Parses a `kpasswd` protocol declaration or RFC 3244 header modifier.
pub(crate) fn parse_kpasswd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("kpasswd"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Kpasswd, (s.start, s.len()))),
        tag(Token::Kw("request")).map(|(_, s)| {
            ParsedField::L7StringField("KPASSWD_MSG_TYPE", "request", (s.start, s.len()))
        }),
        tag(Token::Kw("reply")).map(|(_, s)| {
            ParsedField::L7StringField("KPASSWD_MSG_TYPE", "reply", (s.start, s.len()))
        }),
        (tag(Token::Kw("version")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("KPASSWD_VERSION", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("resultcode")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("KPASSWD_RESULTCODE", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}
