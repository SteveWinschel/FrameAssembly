//! Roco Z21 LAN Digital Command Control Protocol (`z21`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `z21` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `z21`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "z21cmd",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "xheader",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "xdb0",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "locoaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "speed",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "direction",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "funcnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "funcstate",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "turnoutaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bcastflags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serialno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `z21` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_z21_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Z21, "z21", FIELDS, input)
}
