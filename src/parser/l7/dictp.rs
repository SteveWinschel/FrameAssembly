//! Dictionary Server Protocol (DICT) (`dictp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dictp` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dictp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "database",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "word",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "strategy",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "client",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "definition",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msg",
        kind: FieldKind::Str,
    },
];

/// Parses a `dictp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dictp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dictp, "dictp", FIELDS, input)
}
