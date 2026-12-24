//! SPDY Framing Protocol (v3) (`spdy`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `spdy` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `spdy`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "control",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "spdyver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "frametype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pingid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "statuscode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "delta",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "associd",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `spdy` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_spdy_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Spdy, "spdy", FIELDS, input)
}
