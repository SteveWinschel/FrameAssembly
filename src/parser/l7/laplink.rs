//! Laplink (`laplink`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `laplink` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `laplink`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ident",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
];

/// Parses a `laplink` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_laplink_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Laplink, "laplink", FIELDS, input)
}
