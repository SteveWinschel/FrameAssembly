//! Java Debug Wire Protocol (`jdwp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `jdwp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `jdwp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "handshake",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "cmdpkt",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "replypkt",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "id",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cmdset",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "versioncmd",
        kind: FieldKind::Flag,
    },
];

/// Parses a `jdwp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_jdwp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Jdwp, "jdwp", FIELDS, input)
}
