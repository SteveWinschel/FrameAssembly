//! Teledyne LeCroy VICP (`vicp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vicp` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vicp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "operation",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sequence",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "unused",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Str,
    },
];

/// Parses a `vicp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vicp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vicp, "vicp", FIELDS, input)
}
