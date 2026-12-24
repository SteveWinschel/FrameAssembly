//! Monotone Netsync (`netsync`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `netsync` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `netsync`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "size",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "role",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "collection",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "keyname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "errmsg",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "level",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "compressed",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U32,
    },
];

/// Parses a `netsync` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_netsync_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Netsync, "netsync", FIELDS, input)
}
