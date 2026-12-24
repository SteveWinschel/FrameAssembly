//! InfluxDB Line Protocol (HTTP/UDP) (`influxline`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `influxline` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `influxline`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "org",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bucket",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "precision",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "measurement",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "tags",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "fields",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
];

/// Parses a `influxline` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_influxline_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Influxline, "influxline", FIELDS, input)
}
