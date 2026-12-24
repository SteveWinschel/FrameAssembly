//! TETRA Digital Radio Protocol (UDP) (`tetra`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tetra` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tetra`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "channeltype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "addrtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ssi",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "mcc",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mnc",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "la",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "colourcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timeslot",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "framenum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tetra` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tetra_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tetra, "tetra", FIELDS, input)
}
