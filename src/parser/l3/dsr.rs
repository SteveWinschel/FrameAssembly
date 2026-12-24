//! Dynamic Source Routing (DSR) (`dsr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dsr` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dsr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nexthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flowstate",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "opttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rrep",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rerr",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ackreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "srcrt",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "targetip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "salvage",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "segleft",
        kind: FieldKind::U8,
    },
];

/// Parses a `dsr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dsr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dsr, "dsr", FIELDS, input)
}
