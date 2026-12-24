//! Xpress Transport Protocol 4.0 (XTP) (`xtp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xtp` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xtp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "key",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "first",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "cntl",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "dlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sort",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sync",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "sreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "dreq",
        kind: FieldKind::Bool,
    },
];

/// Parses a `xtp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xtp, "xtp", FIELDS, input)
}
