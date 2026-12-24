//! Twisted Banana Binary Serialization (`banana`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `banana` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `banana`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "btype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bval",
        kind: FieldKind::Hex,
    },
];

/// Parses a `banana` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_banana_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Banana, "banana", FIELDS, input)
}
