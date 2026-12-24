//! Application Configuration Access Protocol (ACAP) (`acap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `acap` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `acap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tag",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "capability",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "login",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "logout",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "noop",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "search",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "store",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "dataset",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "entry",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "attr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "text",
        kind: FieldKind::Str,
    },
];

/// Parses a `acap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_acap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Acap, "acap", FIELDS, input)
}
