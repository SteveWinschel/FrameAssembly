//! Realtek Echo Protocol (REP) (`realtekrep`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `realtekrep` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `realtekrep`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "proto",
    kind: FieldKind::U8,
}];

/// Parses a `realtekrep` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_realtekrep_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Realtekrep, "realtekrep", FIELDS, input)
}
