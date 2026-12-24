//! Asynchronous Layered Coding (LCT/ALC) (`alc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `alc` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `alc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "psi",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "codepoint",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cci",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tsi",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "toi",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `alc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_alc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Alc, "alc", FIELDS, input)
}
