//! MEF 8 Circuit Emulation Service over Ethernet (CESoETH) (`cesoeth`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cesoeth` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cesoeth`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ecid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "mbit",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "frg",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cwlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cwseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pattern",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
];

/// Parses a `cesoeth` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cesoeth_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cesoeth, "cesoeth", FIELDS, input)
}
