//! Eudora POP Password Change Protocol (`poppassd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `poppassd` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `poppassd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "value",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "message",
        kind: FieldKind::Str,
    },
];

/// Parses a `poppassd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_poppassd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Poppassd, "poppassd", FIELDS, input)
}
