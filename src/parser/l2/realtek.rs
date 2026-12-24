//! Realtek Layer 2 Protocol (`realtek`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `realtek` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `realtek`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "proto",
    kind: FieldKind::U8,
}];

/// Parses a `realtek` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_realtek_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Realtek, "realtek", FIELDS, input)
}
