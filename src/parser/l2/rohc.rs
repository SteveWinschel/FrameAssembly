//! RObust Header Compression (ROHC over Ethernet) (`rohc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rohc` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rohc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "profile",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "largecid",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "addcid",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "crc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ir",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "irdyn",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "innersrcip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "innerdstip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "innersport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innerdport",
        kind: FieldKind::U16,
    },
];

/// Parses a `rohc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rohc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rohc, "rohc", FIELDS, input)
}
