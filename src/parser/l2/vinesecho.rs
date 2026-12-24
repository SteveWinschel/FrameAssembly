//! Banyan VINES Echo (0x0BAF) (`vinesecho`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vinesecho` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vinesecho`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "echodata",
    kind: FieldKind::Hex,
}];

/// Parses a `vinesecho` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vinesecho_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vinesecho, "vinesecho", FIELDS, input)
}
