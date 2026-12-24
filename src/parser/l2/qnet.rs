//! QNX6 QNET LWL4 Protocol (0x8204) (`qnet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `qnet` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `qnet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lwl4data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `qnet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_qnet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Qnet, "qnet", FIELDS, input)
}
