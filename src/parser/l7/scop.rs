//! ZigBee Smart Energy / SCoP Transport (`scop`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `scop` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `scop`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "xport",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "service",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "type",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U8,
    },
];

/// Parses a `scop` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_scop_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Scop, "scop", FIELDS, input)
}
