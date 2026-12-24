//! Performance Co-Pilot Daemon (PCP pmcd) (`pmcd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pmcd` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pmcd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "fromid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pmid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "errorcode",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "credcount",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "credtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "credver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "features",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "context",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pmcd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pmcd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pmcd, "pmcd", FIELDS, input)
}
