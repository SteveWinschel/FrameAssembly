//! BIND9 Lightweight Resolver (`lwres`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lwres` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lwres`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "noop",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "gabn",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "gnba",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "grbn",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pktflags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "serial",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "result",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "recvlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "authtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "queryname",
        kind: FieldKind::Str,
    },
];

/// Parses a `lwres` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lwres_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lwres, "lwres", FIELDS, input)
}
