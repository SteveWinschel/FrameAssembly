//! eero Mesh Ethernet Protocol (0x9104) (`eero`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `eero` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `eero`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "etype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "edata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `eero` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_eero_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Eero, "eero", FIELDS, input)
}
