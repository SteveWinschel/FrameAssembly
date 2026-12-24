//! Signaling Compression (RFC 3320) (`sigcomp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sigcomp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sigcomp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tbit",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "statelen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "codelen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dest",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "stateid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "bytecode",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "feedback",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "compmsg",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "tcpdelim",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype2",
        kind: FieldKind::Flag,
    },
];

/// Parses a `sigcomp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sigcomp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sigcomp, "sigcomp", FIELDS, input)
}
