//! Active Users (SYSTAT) (`systat`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `systat` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `systat`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "response",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "user",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "tty",
        kind: FieldKind::Str,
    },
];

/// Parses a `systat` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_systat_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Systat, "systat", FIELDS, input)
}
