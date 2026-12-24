//! AYIYA (Anything in Anything IPv6 Tunneling) (`ayiya`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ayiya` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ayiya`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "idlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "idtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "siglen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hashtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "authtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nexthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "epoch",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "identity",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "forward",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "echo",
        kind: FieldKind::Bool,
    },
];

/// Parses a `ayiya` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ayiya_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ayiya, "ayiya", FIELDS, input)
}
