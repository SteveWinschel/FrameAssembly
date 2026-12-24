//! Apache Ignite Thin Client Protocol (`ignite`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ignite` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ignite`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "optype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vermajor",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "verminor",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "verpatch",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "clientcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "user",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "passwd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ignite` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ignite_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ignite, "ignite", FIELDS, input)
}
