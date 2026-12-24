//! DJI UAV Drone Control Protocol (`djiuav`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `djiuav` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `djiuav`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "badcsum",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "year",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "month",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "day",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hour",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "minute",
        kind: FieldKind::U8,
    },
];

/// Parses a `djiuav` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_djiuav_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Djiuav, "djiuav", FIELDS, input)
}
