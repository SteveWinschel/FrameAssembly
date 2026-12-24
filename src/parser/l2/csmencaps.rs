//! Mindspeed CSM Encapsulation Protocol (`csmencaps`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `csmencaps` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `csmencaps`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "index",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "classid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "typeid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `csmencaps` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_csmencaps_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Csmencaps, "csmencaps", FIELDS, input)
}
