//! Quote of the Day (QOTD) (`qotd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `qotd` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `qotd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "quote",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "crlf",
        kind: FieldKind::Bool,
    },
];

/// Parses a `qotd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_qotd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Qotd, "qotd", FIELDS, input)
}
