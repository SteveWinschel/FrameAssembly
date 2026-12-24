//! SSCOPMCE (ITU-T Q.2111) (`sscopmce`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sscopmce` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sscopmce`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sendseq",
        kind: FieldKind::U32,
    },
];

/// Parses a `sscopmce` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sscopmce_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sscopmce, "sscopmce", FIELDS, input)
}
