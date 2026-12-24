//! ESA Enhanced Header Space (EHS) (`ehs`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ehs` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ehs`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "project",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "supportmode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datamode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mission",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "proto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ehs` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ehs_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ehs, "ehs", FIELDS, input)
}
