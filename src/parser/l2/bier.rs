//! Bit Index Explicit Replication (BIER, RFC 8296) (`bier`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bier` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bier`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "biftid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tcval",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bierttl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nibble",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bsl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "entropy",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "oam",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "proto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bfirid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bitstring",
        kind: FieldKind::Hex,
    },
];

/// Parses a `bier` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bier_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bier, "bier", FIELDS, input)
}
