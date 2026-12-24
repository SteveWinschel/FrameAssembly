//! Shim6 Level 3 Multihoming Shim Protocol (`shim6`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `shim6` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `shim6`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nexthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrextlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "i1",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "r1",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "i2",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "r2",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "keepalive",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ctag",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::U32,
    },
];

/// Parses a `shim6` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_shim6_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Shim6, "shim6", FIELDS, input)
}
