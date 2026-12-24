//! Git Smart Protocol (git://) (`git`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `git` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `git`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "service",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "repo",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "targethost",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "gitver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktline",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "flush",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "delim",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "respend",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "oid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "caps",
        kind: FieldKind::Str,
    },
];

/// Parses a `git` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_git_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Git, "git", FIELDS, input)
}
