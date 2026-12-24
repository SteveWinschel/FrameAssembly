//! SNMP Multiplex Protocol (SMUX) (`smux`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `smux` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `smux`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pdu",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "reason",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "smuxver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "identity",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "descr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "passwd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "subtree",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "operation",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "commit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::I32,
    },
];

/// Parses a `smux` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_smux_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Smux, "smux", FIELDS, input)
}
