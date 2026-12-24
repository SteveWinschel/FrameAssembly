//! Finger User Information Protocol (`finger`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `finger` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `finger`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "query",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Str,
    },
];

/// Parses a `finger` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_finger_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Finger, "finger", FIELDS, input)
}
