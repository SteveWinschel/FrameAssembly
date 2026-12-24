//! WHOIS (RFC 3912) Layer 7 domain and IP registry lookup protocol field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 3912 `whois` directory lookup
//! queries and registry responses in FrameAssembly `.frasm` specifications. It recognizes the
//! `whois` protocol keyword, direction flags (`query`, `response`), queried domain names or IP
//! prefixes (`domain`), and sponsoring registrar names (`registrar`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, tag};

/// Parses a WHOIS protocol declaration or domain lookup field.
pub(crate) fn parse_whois_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("whois"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Whois, (s.start, s.len()))),
        (tag(Token::Kw("domain")), parse_any_str)
            .map(|((_, s), v)| ParsedField::L7StringField("DOMAIN", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("registrar")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("REGISTRAR", v, (s.start, s.end - s.start))
        }),
        tag(Token::Kw("query")).map(|(_, s)| ParsedField::L7Flag("QUERY", (s.start, s.len()))),
        tag(Token::Kw("response"))
            .map(|(_, s)| ParsedField::L7Flag("RESPONSE", (s.start, s.len()))),
    ))
    .parse_next(input)
}
