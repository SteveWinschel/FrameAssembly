//! AppleTalk Address Resolution Protocol (AARP) (`aarp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `aarp` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `aarp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hwtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "prototype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hwlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protolen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "request",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "probe",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "srchw",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "srcnet",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcnode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dsthw",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "dstnet",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstnode",
        kind: FieldKind::U8,
    },
];

/// Parses a `aarp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_aarp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Aarp, "aarp", FIELDS, input)
}
