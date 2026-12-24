//! ELCOM-90 Communication Protocol (`elcom`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `elcom` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `elcom`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "reason",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "result",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "grouptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "groupnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "groupprio",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "groupsize",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "groupidx1",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "groupidx2",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "oid",
        kind: FieldKind::Str,
    },
];

/// Parses a `elcom` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_elcom_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Elcom, "elcom", FIELDS, input)
}
