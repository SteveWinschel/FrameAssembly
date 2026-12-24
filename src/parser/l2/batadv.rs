//! B.A.T.M.A.N. Advanced Layer 2 Mesh (BATADV) (`batadv`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `batadv` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `batadv`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "batttl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "orig",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "prevsender",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tvlvlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ogm",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bcast",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "unicast",
        kind: FieldKind::Bool,
    },
];

/// Parses a `batadv` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_batadv_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Batadv, "batadv", FIELDS, input)
}
