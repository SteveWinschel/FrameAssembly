//! Riemann Event Stream Protocol (`riemann`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `riemann` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `riemann`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "length",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ok",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "error",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "evhost",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "service",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "state",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "metric",
        kind: FieldKind::F32Bits,
    },
    FieldSpec {
        name: "evttl",
        kind: FieldKind::F32Bits,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `riemann` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_riemann_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Riemann, "riemann", FIELDS, input)
}
