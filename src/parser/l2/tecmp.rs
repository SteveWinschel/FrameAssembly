//! Technica Engineering Capture Module Protocol (TECMP) (`tecmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tecmp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tecmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "deviceid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "counter",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "datatype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "devflags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "interfaceid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "dataflags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "canid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tecmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tecmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tecmp, "tecmp", FIELDS, input)
}
