//! Link Management Protocol (GMPLS) (`lmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lmp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hello",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "config",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "configack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "confignack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "beginverify",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "endverify",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "linksummary",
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
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "txseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rcvseq",
        kind: FieldKind::U32,
    },
];

/// Parses a `lmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lmp, "lmp", FIELDS, input)
}
