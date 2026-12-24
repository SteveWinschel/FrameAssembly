//! Nex Protocol (`nex`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nex` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nex`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "selector",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `nex` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nex_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nex, "nex", FIELDS, input)
}
