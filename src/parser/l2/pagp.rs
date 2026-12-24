//! Cisco Port Aggregation Protocol (PAgP) (`pagp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pagp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pagp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "localdevid",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "locallearn",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "localprio",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "localif",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "localgroup",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "partnerdevid",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "partnergroup",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "partnerif",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "agport",
        kind: FieldKind::U16,
    },
];

/// Parses a `pagp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pagp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pagp, "pagp", FIELDS, input)
}
