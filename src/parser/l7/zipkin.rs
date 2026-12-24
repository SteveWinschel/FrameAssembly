//! Zipkin HTTP v2 JSON Spans (`zipkin`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zipkin` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zipkin`.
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
        name: "traceid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "spanid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "parentid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "spanname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "service",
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

/// Parses a `zipkin` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zipkin_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zipkin, "zipkin", FIELDS, input)
}
