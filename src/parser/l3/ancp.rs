//! Access Node Control Protocol (ANCP) (`ancp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ancp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ancp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "adjacency",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "portup",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "portdown",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "timer",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "partitionid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "transid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sendername",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "receivername",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "senderport",
        kind: FieldKind::U32,
    },
];

/// Parses a `ancp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ancp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ancp, "ancp", FIELDS, input)
}
