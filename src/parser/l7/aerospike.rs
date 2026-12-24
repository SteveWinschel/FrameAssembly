//! Aerospike Wire Protocol (`aerospike`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `aerospike` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `aerospike`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "asver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "astype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "info",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hdrsz",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "info1",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "info2",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "resultcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "namespace",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `aerospike` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_aerospike_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Aerospike, "aerospike", FIELDS, input)
}
