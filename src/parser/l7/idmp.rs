//! X.519 Internet Directly Mapped Protocol (IDMP) (`idmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `idmp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `idmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "idmpver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "final",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "idmplen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "invokeid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "protooid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "callingae",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "calledae",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "argder",
        kind: FieldKind::Hex,
    },
];

/// Parses a `idmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_idmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Idmp, "idmp", FIELDS, input)
}
