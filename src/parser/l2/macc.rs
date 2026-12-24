//! IEEE 802.3 MAC Control (PAUSE) (`macc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `macc` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `macc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "quanta",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "grantcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "llid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "synctime",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "echoed",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `macc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_macc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Macc, "macc", FIELDS, input)
}
