//! ITU-T H.245 Multimedia Control (`h245`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `h245` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `h245`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgchoice",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "decision",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tpkt",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "perbytes",
        kind: FieldKind::Hex,
    },
];

/// Parses a `h245` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_h245_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::H245, "h245", FIELDS, input)
}
