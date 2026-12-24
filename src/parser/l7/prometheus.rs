//! Prometheus / OpenMetrics Text Exposition (`prometheus`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `prometheus` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `prometheus`.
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
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "metric",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "labels",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "value",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `prometheus` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_prometheus_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Prometheus, "prometheus", FIELDS, input)
}
