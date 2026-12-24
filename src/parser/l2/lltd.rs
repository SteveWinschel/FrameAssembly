//! Link Layer Topology Discovery (LLTD) (`lltd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lltd` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lltd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tos",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "function",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "realdst",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "realsrc",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "gennum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "numstations",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "discover",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "hello",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "query",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "reset",
        kind: FieldKind::Bool,
    },
];

/// Parses a `lltd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lltd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lltd, "lltd", FIELDS, input)
}
