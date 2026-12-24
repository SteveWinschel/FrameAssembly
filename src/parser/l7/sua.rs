//! SCCP User Adaptation Layer (`sua`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sua` and all 16 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sua`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "aspup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "aspupack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "aspdown",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "aspdownack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "beat",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "beatack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "aspactive",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "aspactiveack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgclass",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "spare",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "aspid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "infostr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "routingctx",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cldt",
        kind: FieldKind::Flag,
    },
];

/// Parses a `sua` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sua_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sua, "sua", FIELDS, input)
}
