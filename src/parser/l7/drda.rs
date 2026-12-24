//! Distributed Relational Database Architecture (IBM DRDA / DDM) Layer 7 winnow parser combinators.
//!
//! This module parses `drda` frame declarations, DDM command selector flags (`excsat`,
//! `excsatrd`, `accsec`, `secchk`, `accrdb`), correlation tag `correlid`, and string identity
//! parameters (`srvnam`, `rdbnam`) into protocol-scoped [`ParsedField`] entries using bounded
//! `alt` tuples and `cut_err` once each parameter tag commits.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, parse_u16, tag};

/// Parses primary `drda` protocol token and DDM command flags (`<= 8` `alt` arms).
fn parse_drda_flags<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("drda"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Drda, (s.start, s.end - s.start))),
        tag(Token::Kw("excsat"))
            .map(|(_, s)| ParsedField::L7Flag("DRDA_EXCSAT", (s.start, s.end - s.start))),
        tag(Token::Kw("excsatrd"))
            .map(|(_, s)| ParsedField::L7Flag("DRDA_EXCSATRD", (s.start, s.end - s.start))),
        tag(Token::Kw("accsec"))
            .map(|(_, s)| ParsedField::L7Flag("DRDA_ACCSEC", (s.start, s.end - s.start))),
        tag(Token::Kw("secchk"))
            .map(|(_, s)| ParsedField::L7Flag("DRDA_SECCHK", (s.start, s.end - s.start))),
        tag(Token::Kw("accrdb"))
            .map(|(_, s)| ParsedField::L7Flag("DRDA_ACCRDB", (s.start, s.end - s.start))),
    ))
    .parse_next(input)
}

/// Parses DRDA numeric correlation ID and EBCDIC string parameter modifiers.
fn parse_drda_params<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        (tag(Token::Kw("correlid")), cut_err(parse_u16)).map(|((_, s), v)| {
            ParsedField::L7U32Field("DRDA_CORREL_ID", u32::from(v), (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("srvnam")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("DRDA_SRVNAM", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("rdbnam")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("DRDA_RDBNAM", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}

/// Parses a `drda` protocol declaration or DDM DSS modifier field.
pub(crate) fn parse_drda_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((parse_drda_flags, parse_drda_params)).parse_next(input)
}
