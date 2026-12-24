//! Character Generator Protocol (`chargen`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `chargen` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `chargen`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "data",
    kind: FieldKind::Str,
}];

/// Parses a `chargen` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_chargen_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Chargen, "chargen", FIELDS, input)
}
