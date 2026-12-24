//! Transparent Inter Process Communication (TIPC) (`tipc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tipc` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tipc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tipcver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "user",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrsize",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nonseq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "msgsz",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ackseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "linkseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "prevnode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "origport",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "destport",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "l2only",
        kind: FieldKind::Bool,
    },
];

/// Parses a `tipc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tipc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tipc, "tipc", FIELDS, input)
}
