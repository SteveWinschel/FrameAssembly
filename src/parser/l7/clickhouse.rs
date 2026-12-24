//! ClickHouse Native TCP Protocol (`clickhouse`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `clickhouse` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `clickhouse`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pktcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clientname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "vermajor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "verminor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "revision",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "database",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "user",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sql",
        kind: FieldKind::Str,
    },
];

/// Parses a `clickhouse` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_clickhouse_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Clickhouse, "clickhouse", FIELDS, input)
}
