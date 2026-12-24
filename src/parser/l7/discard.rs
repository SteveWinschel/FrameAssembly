//! Discard Protocol (`discard`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `discard` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `discard`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "text",
        kind: FieldKind::Str,
    },
];

/// Parses a `discard` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_discard_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Discard, "discard", FIELDS, input)
}
