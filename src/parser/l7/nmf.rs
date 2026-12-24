//! .NET Message Framing Protocol (NMF / MC-NMF) (`nmf`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nmf` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nmf`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "major",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "minor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "via",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "encoding",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "upgrade",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "endpreamble",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "sizedlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "recordtype",
        kind: FieldKind::U8,
    },
];

/// Parses a `nmf` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nmf_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nmf, "nmf", FIELDS, input)
}
