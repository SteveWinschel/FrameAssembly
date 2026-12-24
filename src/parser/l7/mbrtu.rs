//! Modbus RTU over TCP/UDP (`mbrtu`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mbrtu` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mbrtu`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "unitid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "func",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "addr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "count",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "isresponse",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "crc16",
        kind: FieldKind::U16,
    },
];

/// Parses a `mbrtu` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mbrtu_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mbrtu, "mbrtu", FIELDS, input)
}
