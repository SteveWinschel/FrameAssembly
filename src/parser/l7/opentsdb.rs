//! OpenTSDB Telnet Put Protocol (`opentsdb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `opentsdb` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `opentsdb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "metric",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "value",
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

/// Parses a `opentsdb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_opentsdb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Opentsdb, "opentsdb", FIELDS, input)
}
