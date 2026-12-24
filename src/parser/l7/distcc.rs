//! distcc Distributed Compiler Protocol (`distcc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `distcc` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `distcc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "distver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cdir",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "argc",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "argv",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "arg1",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "arg2",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "doti",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sout",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "doto",
        kind: FieldKind::Hex,
    },
];

/// Parses a `distcc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_distcc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Distcc, "distcc", FIELDS, input)
}
