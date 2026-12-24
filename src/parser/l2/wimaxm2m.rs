//! WiMAX MAC-to-MAC (M2M) Ethernet (0x08F0) (`wimaxm2m`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wimaxm2m` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wimaxm2m`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "m2mdata",
    kind: FieldKind::Hex,
}];

/// Parses a `wimaxm2m` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wimaxm2m_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wimaxm2m, "wimaxm2m", FIELDS, input)
}
