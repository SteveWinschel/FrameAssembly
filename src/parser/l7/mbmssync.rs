//! 3GPP MBMS Synchronisation Protocol (SYNC) (`mbmssync`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mbmssync` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mbmssync`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "spare",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pktnr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "elapsedoct",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hdrcrc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "payloadcrc",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `mbmssync` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mbmssync_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mbmssync, "mbmssync", FIELDS, input)
}
