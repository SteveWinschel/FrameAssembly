//! StatsD Metrics Protocol (`statsd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `statsd` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `statsd`.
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
        name: "mtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "samplerate",
        kind: FieldKind::Str,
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

/// Parses a `statsd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_statsd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Statsd, "statsd", FIELDS, input)
}
