//! IS-IS over IPv4 (`isisipv4`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `isisipv4` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `isisipv4`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "irpd",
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
        name: "idlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "circtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sysid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "holdtime",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pdulen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "localcid",
        kind: FieldKind::U8,
    },
];

/// Parses a `isisipv4` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_isisipv4_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Isisipv4, "isisipv4", FIELDS, input)
}
