//! Banyan VINES IP (`vinesip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vinesip` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vinesip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hops",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protocol",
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
    FieldSpec {
        name: "ipc",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "spp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "arp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rtp",
        kind: FieldKind::Bool,
    },
];

/// Parses a `vinesip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vinesip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vinesip, "vinesip", FIELDS, input)
}
