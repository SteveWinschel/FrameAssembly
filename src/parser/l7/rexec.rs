//! BSD Remote Process Execution Protocol (`rexec`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rexec` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rexec`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "stderrport",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
];

/// Parses a `rexec` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rexec_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rexec, "rexec", FIELDS, input)
}
