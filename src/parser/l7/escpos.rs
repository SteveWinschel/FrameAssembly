//! Epson ESC/POS Thermal Receipt Printer (`escpos`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `escpos` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `escpos`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "init",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "align",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bold",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "cut",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "feed",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "text",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "raw",
        kind: FieldKind::Hex,
    },
];

/// Parses a `escpos` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_escpos_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Escpos, "escpos", FIELDS, input)
}
