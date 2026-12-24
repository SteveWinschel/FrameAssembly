//! ISO 8473 Connectionless Network Protocol (CLNP) (`clnp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `clnp` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `clnp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nlpid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lifetime",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "moreseg",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "er",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seglen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstnsap",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "srcnsap",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "duid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "segoff",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "totallen",
        kind: FieldKind::U16,
    },
];

/// Parses a `clnp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_clnp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Clnp, "clnp", FIELDS, input)
}
