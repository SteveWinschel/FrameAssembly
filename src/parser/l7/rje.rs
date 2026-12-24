//! Remote Job Entry (RJE) (`rje`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rje` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rje`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "argument",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "text",
        kind: FieldKind::Str,
    },
];

/// Parses a `rje` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rje_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rje, "rje", FIELDS, input)
}
