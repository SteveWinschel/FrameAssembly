//! IP Encapsulation Header (RFC 1241) (`rfc1241encap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rfc1241encap` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rfc1241encap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reason",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flowid",
        kind: FieldKind::U32,
    },
];

/// Parses a `rfc1241encap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rfc1241encap_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rfc1241encap, "rfc1241encap", FIELDS, input)
}
