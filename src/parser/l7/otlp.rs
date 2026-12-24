//! OpenTelemetry Protocol (OTLP/HTTP) (`otlp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `otlp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `otlp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "signal",
        kind: FieldKind::Str,
    },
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
        name: "contenttype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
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
        name: "spanname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `otlp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_otlp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Otlp, "otlp", FIELDS, input)
}
