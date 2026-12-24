//! ITU-T T.124 Generic Conference Control (GCC) (`t124`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `t124` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `t124`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "key",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "h221",
        kind: FieldKind::Str,
    },
];

/// Parses a `t124` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_t124_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::T124, "t124", FIELDS, input)
}
