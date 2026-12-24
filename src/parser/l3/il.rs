//! Plan 9 IL Transport Protocol (`il`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `il` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `il`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "iltype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "special",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ilsrc",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ildst",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ilid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ilack",
        kind: FieldKind::U32,
    },
];

/// Parses a `il` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_il_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Il, "il", FIELDS, input)
}
