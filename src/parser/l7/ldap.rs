//! Lightweight Directory Access Protocol (LDAPv3) Layer 7 directory service field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 4511 `ldap` directory operations
//! in FrameAssembly `.frasm` specifications. It recognizes the `ldap` protocol keyword, BER message
//! identifiers (`msgid`), protocol operation flags (`bindreq`, `bindres`, `searchreq`,
//! `searchentry`, `searchdone`, `unbindreq`), distinguished names (`basedn`), search filters
//! (`filter`), and LDAP result codes (`resultcode`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_i32, parse_str_val, parse_u32, tag};

/// Parses an LDAP protocol declaration or directory operation field.
pub(crate) fn parse_ldap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("ldap"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Ldap, (s.start, s.len()))),
            (tag(Token::Kw("msgid")), parse_i32)
                .map(|((_, s), v)| ParsedField::L7I32Field("MSGID", v, (s.start, s.end - s.start))),
            tag(Token::Kw("bindreq"))
                .map(|(_, s)| ParsedField::L7Flag("BIND_REQ", (s.start, s.len()))),
            tag(Token::Kw("bindres"))
                .map(|(_, s)| ParsedField::L7Flag("BIND_RES", (s.start, s.len()))),
            tag(Token::Kw("searchreq"))
                .map(|(_, s)| ParsedField::L7Flag("SEARCH_REQ", (s.start, s.len()))),
            tag(Token::Kw("searchentry"))
                .map(|(_, s)| ParsedField::L7Flag("SEARCH_ENTRY", (s.start, s.len()))),
        )),
        alt((
            tag(Token::Kw("searchdone"))
                .map(|(_, s)| ParsedField::L7Flag("SEARCH_DONE", (s.start, s.len()))),
            tag(Token::Kw("unbindreq"))
                .map(|(_, s)| ParsedField::L7Flag("UNBIND_REQ", (s.start, s.len()))),
            (tag(Token::Kw("basedn")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("BASE_DN", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("filter")), cut_err(parse_str_val)).map(|((_, s), v)| {
                ParsedField::L7StringField("FILTER", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("resultcode")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("RESULT_CODE", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}
