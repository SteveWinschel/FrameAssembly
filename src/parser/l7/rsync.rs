//! RSYNC File Synchroniser Protocol (`rsync`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rsync` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rsync`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "kind",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "major",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "minor",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "module",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "motd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "challenge",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "digest",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "errtext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "user",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "crlf",
        kind: FieldKind::Bool,
    },
];

/// Parses a `rsync` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rsync_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rsync, "rsync", FIELDS, input)
}
