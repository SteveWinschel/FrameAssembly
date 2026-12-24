//! Pegasus Lightweight Stream Control (`lsc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lsc` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lsc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "transid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "statuscode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "streamhandle",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "startnpt",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "stopnpt",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "currentnpt",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "scalenum",
        kind: FieldKind::I16,
    },
    FieldSpec {
        name: "scaledenum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mode",
        kind: FieldKind::U8,
    },
];

/// Parses a `lsc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lsc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lsc, "lsc", FIELDS, input)
}
