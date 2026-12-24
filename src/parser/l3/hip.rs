//! Host Identity Protocol v2 (HIP) (`hip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hip` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nexthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pkttype",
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
        name: "update",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "notify",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "controls",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "senderhit",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "receiverhit",
        kind: FieldKind::Hex,
    },
];

/// Parses a `hip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hip, "hip", FIELDS, input)
}
