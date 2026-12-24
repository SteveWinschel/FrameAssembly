//! DL/T 645-2007 Smart Electricity Meter (`dlt645`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dlt645` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dlt645`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "fepreamble",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "meteraddr",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "ctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dataid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U8,
    },
];

/// Parses a `dlt645` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dlt645_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dlt645, "dlt645", FIELDS, input)
}
