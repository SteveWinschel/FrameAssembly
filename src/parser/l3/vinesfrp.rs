//! Banyan VINES Fragmentation Protocol (FRP) (`vinesfrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vinesfrp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vinesfrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bom",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "eom",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vipcksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "vipproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstnet",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstsub",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcnet",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcsub",
        kind: FieldKind::U16,
    },
];

/// Parses a `vinesfrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vinesfrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vinesfrp, "vinesfrp", FIELDS, input)
}
