//! GraphQL over HTTP (`graphql`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `graphql` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `graphql`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "query",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "opname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "variables",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `graphql` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_graphql_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Graphql, "graphql", FIELDS, input)
}
