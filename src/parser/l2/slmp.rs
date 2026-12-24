//! Mitsubishi Seamless Message Protocol (SLMP) (`slmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `slmp` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `slmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "subheader",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "netno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "plcno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "iomodule",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "stationno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "timer",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "subcmd",
        kind: FieldKind::U16,
    },
];

/// Parses a `slmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_slmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Slmp, "slmp", FIELDS, input)
}
