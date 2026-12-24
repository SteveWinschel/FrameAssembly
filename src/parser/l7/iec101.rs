//! IEC 60870-5-101 (`iec101`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iec101` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iec101`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "linkaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "typeid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vsq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cot",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "commonaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ioa",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "qoi",
        kind: FieldKind::U8,
    },
];

/// Parses a `iec101` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iec101_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iec101, "iec101", FIELDS, input)
}
