//! Grafana Loki HTTP Push/Query API (`loki`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `loki` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `loki`.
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
        name: "tenantid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "labels",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "logline",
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

/// Parses a `loki` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_loki_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Loki, "loki", FIELDS, input)
}
