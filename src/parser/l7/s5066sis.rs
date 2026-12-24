//! STANAG 5066 SIS Layer (`s5066sis`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `s5066sis` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `s5066sis`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sapid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rank",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "txmode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "confirm",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "inorder",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "extended",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "retries",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `s5066sis` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_s5066sis_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::S5066sis, "s5066sis", FIELDS, input)
}
