//! Echo Protocol (`echoproto`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `echoproto` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `echoproto`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "text",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "isresponse",
        kind: FieldKind::Bool,
    },
];

/// Parses a `echoproto` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_echoproto_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Echoproto, "echoproto", FIELDS, input)
}
