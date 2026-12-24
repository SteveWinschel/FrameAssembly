//! IEC 60870-5-103 (`iec103`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iec103` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iec103`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "linkaddr",
        kind: FieldKind::U8,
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
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "asduaddr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "functype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "infonum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "scn",
        kind: FieldKind::U8,
    },
];

/// Parses a `iec103` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iec103_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iec103, "iec103", FIELDS, input)
}
