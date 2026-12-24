//! Binary Floor Control Protocol (`bfcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bfcp` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bfcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "fbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "primitive",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdulen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "confid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "txnid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "userid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "attrs",
        kind: FieldKind::Hex,
    },
];

/// Parses a `bfcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bfcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bfcp, "bfcp", FIELDS, input)
}
