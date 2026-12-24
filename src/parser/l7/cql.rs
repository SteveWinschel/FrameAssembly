//! Apache Cassandra Query Language (CQL Binary Protocol v4) Layer 7 winnow parser combinators.
//!
//! This module parses `cql` frame declarations, frame type flags (`options`, `supported`,
//! `startup`, `ready`, `query`, `result`, `authresponse`), and modifier parameters (`streamid`,
//! `query <str>`) into protocol-scoped [`ParsedField`] variants. Notice that the dual-role
//! `query` keyword matches `(Token::Kw("query"), parse_raw_string_lit)` before bare `Token::Kw("query")`
//! so both `cql query` and `cql query "SELECT ..."` compose cleanly.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_raw_string_lit, parse_u16, tag};

/// Parses primary `cql` keyword and CQL v4 opcode selector flags (`<= 8` `alt` arms).
fn parse_cql_flags<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("cql"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Cql, (s.start, s.end - s.start))),
        tag(Token::Kw("options"))
            .map(|(_, s)| ParsedField::L7Flag("CQL_OPTIONS", (s.start, s.end - s.start))),
        tag(Token::Kw("supported"))
            .map(|(_, s)| ParsedField::L7Flag("CQL_SUPPORTED", (s.start, s.end - s.start))),
        tag(Token::Kw("startup"))
            .map(|(_, s)| ParsedField::L7Flag("CQL_STARTUP", (s.start, s.end - s.start))),
        tag(Token::Kw("ready"))
            .map(|(_, s)| ParsedField::L7Flag("CQL_READY", (s.start, s.end - s.start))),
        tag(Token::Kw("result"))
            .map(|(_, s)| ParsedField::L7Flag("CQL_RESULT", (s.start, s.end - s.start))),
        tag(Token::Kw("authresponse"))
            .map(|(_, s)| ParsedField::L7Flag("CQL_AUTH_RESPONSE", (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}

/// Parses CQL modifiers and dual-role `query` / `query <str>` clauses (`<= 8` `alt` arms).
fn parse_cql_params<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        (tag(Token::Kw("streamid")), cut_err(parse_u16)).map(|((_, s), v)| {
            ParsedField::L7U32Field("CQL_STREAM_ID", u32::from(v), (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("query")), parse_raw_string_lit).map(|((_, s), v)| {
            ParsedField::L7StringField("CQL_QUERY", v, (s.start, s.end - s.start))
        }),
        tag(Token::Kw("query"))
            .map(|(_, s)| ParsedField::L7Flag("CQL_QUERY_FLAG", (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}

/// Parses a `cql` protocol declaration, opcode flag, or query modifier field.
pub(crate) fn parse_cql_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((parse_cql_flags, parse_cql_params)).parse_next(input)
}
