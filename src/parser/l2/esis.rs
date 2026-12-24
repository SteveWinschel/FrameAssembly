//! ISO 9542 End System to Intermediate System (ES-IS) (`esis`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `esis` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `esis`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nlpid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "esh",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ish",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rd",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "holdtime",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "numaddrs",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nsap",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "snpa",
        kind: FieldKind::Mac,
    },
];

/// Parses a `esis` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_esis_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Esis, "esis", FIELDS, input)
}
