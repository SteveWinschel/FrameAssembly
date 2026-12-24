//! Mobile IPv6 Mobility Header (MIPv6) (`mipv6`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mipv6` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mipv6`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nexthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mhtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "brr",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "hoti",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "coti",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bu",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ba",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "be",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "homebit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "lifetime",
        kind: FieldKind::U16,
    },
];

/// Parses a `mipv6` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mipv6_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mipv6, "mipv6", FIELDS, input)
}
