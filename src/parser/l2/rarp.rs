//! Reverse Address Resolution Protocol (RARP) (`rarp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rarp` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rarp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "htype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ptype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "plen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sendermac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "senderip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "targetmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "targetip",
        kind: FieldKind::Ip,
    },
];

/// Parses a `rarp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rarp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rarp, "rarp", FIELDS, input)
}
