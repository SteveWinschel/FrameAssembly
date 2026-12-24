//! Distributed Interactive Simulation (DIS) (`dis`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dis` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dis`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "exerciseid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "family",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "site",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "appid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "entityid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "forceid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "kind",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "domain",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "country",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "marking",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "padding",
        kind: FieldKind::U16,
    },
];

/// Parses a `dis` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dis_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dis, "dis", FIELDS, input)
}
