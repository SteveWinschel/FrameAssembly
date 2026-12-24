//! Graphite Carbon Plaintext Protocol (`graphite`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `graphite` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `graphite`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "metric",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "value",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "tags",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "raw",
        kind: FieldKind::Str,
    },
];

/// Parses a `graphite` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_graphite_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Graphite, "graphite", FIELDS, input)
}
