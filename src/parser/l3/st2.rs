//! Internet Stream Protocol Version 2 (ST2) (`st2`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `st2` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `st2`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "stype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "totlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hdrcksum",
        kind: FieldKind::U32,
    },
];

/// Parses a `st2` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_st2_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::St2, "st2", FIELDS, input)
}
