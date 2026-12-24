//! Reliable Data Protocol (RFC 908/1151 RDP) (`rfc908rdp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rfc908rdp` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rfc908rdp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rdpsport",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rdpdport",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rdpack",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
];

/// Parses a `rfc908rdp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rfc908rdp_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rfc908rdp, "rfc908rdp", FIELDS, input)
}
