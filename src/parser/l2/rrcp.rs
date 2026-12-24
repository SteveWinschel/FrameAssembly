//! Realtek Remote Control Protocol (RRCP) (`rrcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rrcp` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rrcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "proto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reply",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "authkey",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "regaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "regdata",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "downlink",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "uplink",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "uplinkmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "chipid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "vendorid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hello",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "get",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "set",
        kind: FieldKind::Bool,
    },
];

/// Parses a `rrcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rrcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rrcp, "rrcp", FIELDS, input)
}
