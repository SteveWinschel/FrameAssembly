//! IEEE 1722 Clock Reference Format (`crf`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `crf` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `crf`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "type",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "crflen",
        kind: FieldKind::U16,
    },
];

/// Parses a `crf` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_crf_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Crf, "crf", FIELDS, input)
}
