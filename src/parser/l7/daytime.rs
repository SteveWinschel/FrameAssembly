//! Daytime Protocol (`daytime`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `daytime` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `daytime`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "timestr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "isrequest",
        kind: FieldKind::Bool,
    },
];

/// Parses a `daytime` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_daytime_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Daytime, "daytime", FIELDS, input)
}
