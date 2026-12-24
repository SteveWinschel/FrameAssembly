//! Reliable UDP (RUDP, draft-ietf-sigtran-reliable-udp) (`rudp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rudp` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rudp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ackno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `rudp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rudp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rudp, "rudp", FIELDS, input)
}
