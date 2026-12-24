//! ManageSieve Mail Filter Management (`sieve`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sieve` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sieve`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "scriptname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "script",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mechanism",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "authdata",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "capability",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "respcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msg",
        kind: FieldKind::Str,
    },
];

/// Parses a `sieve` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sieve_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sieve, "sieve", FIELDS, input)
}
