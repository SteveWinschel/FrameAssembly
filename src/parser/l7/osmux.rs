//! Osmocom Osmux AMR Multiplexing (`osmux`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `osmux` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `osmux`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rtpm",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ft",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ctr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "amrf",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "amrq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "amrcmr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "amrft",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `osmux` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_osmux_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Osmux, "osmux", FIELDS, input)
}
