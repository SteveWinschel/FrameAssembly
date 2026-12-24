//! RethinkDB V1_0 Wire Protocol (`rethinkdb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rethinkdb` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rethinkdb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "protoversion",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "authmethod",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "user",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "token",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "queryjson",
        kind: FieldKind::Str,
    },
];

/// Parses a `rethinkdb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rethinkdb_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rethinkdb, "rethinkdb", FIELDS, input)
}
