//! ZeroMQ Message Transport Protocol (ZMTP 3.x) (`zmtp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zmtp` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zmtp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sigprefix",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sigsuffix",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "major",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "minor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mechanism",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "asserver",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `zmtp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zmtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zmtp, "zmtp", FIELDS, input)
}
