//! ATA over Ethernet (AoE) (`aoe`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `aoe` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `aoe`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "errorflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "major",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "minor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tag",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bufcnt",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "firmware",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "scnt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "aoever",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ccmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "aflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lba",
        kind: FieldKind::U64,
    },
];

/// Parses a `aoe` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_aoe_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Aoe, "aoe", FIELDS, input)
}
