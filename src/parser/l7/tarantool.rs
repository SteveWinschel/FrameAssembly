//! Tarantool IPROTO Binary Protocol (`tarantool`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tarantool` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tarantool`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "reqtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sync",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "schemaid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "spaceid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "indexid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "limit",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "offset",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tarantool` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tarantool_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tarantool, "tarantool", FIELDS, input)
}
