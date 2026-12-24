//! Ubiquiti Discovery Protocol (UBDP) (`ubdp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ubdp` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ubdp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "size",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ubdp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ubdp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ubdp, "ubdp", FIELDS, input)
}
