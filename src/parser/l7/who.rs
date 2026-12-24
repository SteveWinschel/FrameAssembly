//! BSD Remote Who Protocol (rwho) (`who`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `who` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `who`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "whover",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "whotype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sendtime",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "recvtime",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "load1",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "load5",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "load15",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "boottime",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ttyline",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "idle",
        kind: FieldKind::U32,
    },
];

/// Parses a `who` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_who_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Who, "who", FIELDS, input)
}
