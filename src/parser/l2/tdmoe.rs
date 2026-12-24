//! Digium TDMoE Protocol (0xD00D) (`tdmoe`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tdmoe` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tdmoe`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "subaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "samples",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "channels",
        kind: FieldKind::U8,
    },
];

/// Parses a `tdmoe` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tdmoe_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tdmoe, "tdmoe", FIELDS, input)
}
