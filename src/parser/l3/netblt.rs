//! Bulk Data Transfer Protocol (NETBLT) (`netblt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `netblt` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `netblt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "connid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "nbaltack",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "nbdport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nbsport",
        kind: FieldKind::U16,
    },
];

/// Parses a `netblt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_netblt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Netblt, "netblt", FIELDS, input)
}
