//! Common Open Policy Service (`cops`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cops` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cops`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ka",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "req",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "dec",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rpt",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "drq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ssq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "opn",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "cat",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "cc",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ssc",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clienttype",
        kind: FieldKind::U16,
    },
];

/// Parses a `cops` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cops_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cops, "cops", FIELDS, input)
}
