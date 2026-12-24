//! Firebird SQL Database Remote Protocol (`gdsdb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gdsdb` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gdsdb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "protocolver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "arch",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "conntype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "objhandle",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "path",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "dialect",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sqltext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `gdsdb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gdsdb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gdsdb, "gdsdb", FIELDS, input)
}
