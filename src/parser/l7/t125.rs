//! ITU-T T.125 Multipoint Communication Service (MCS) (`t125`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `t125` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `t125`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "callingdom",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "calleddom",
        kind: FieldKind::U8,
    },
];

/// Parses a `t125` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_t125_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::T125, "t125", FIELDS, input)
}
