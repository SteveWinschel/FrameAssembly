//! Open Supervised Device Protocol (SIA OSDP v2.2) (`osdp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `osdp` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `osdp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "som",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "addr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "usecrc",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "scb",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmddata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "checkval",
        kind: FieldKind::U16,
    },
];

/// Parses a `osdp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_osdp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Osdp, "osdp", FIELDS, input)
}
