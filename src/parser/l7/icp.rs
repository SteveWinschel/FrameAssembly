//! Internet Cache Protocol (`icp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `icp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `icp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "query",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "hit",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "miss",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "err",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "denied",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "options",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "optdata",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sender",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "url",
        kind: FieldKind::Str,
    },
];

/// Parses a `icp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_icp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Icp, "icp", FIELDS, input)
}
