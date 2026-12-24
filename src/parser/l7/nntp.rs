//! Network News Transfer Protocol (NNTP) (`nntp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nntp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nntp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "newsgroup",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "articleid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "listkw",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "authuser",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "authpass",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "range",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "headername",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "statuscode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "statustext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "posting",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "multiline",
        kind: FieldKind::Str,
    },
];

/// Parses a `nntp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nntp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nntp, "nntp", FIELDS, input)
}
