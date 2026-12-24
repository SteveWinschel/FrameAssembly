//! DEC Local Area Transport (LAT) (`declat`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `declat` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `declat`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rrf",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "master",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "numslots",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstconn",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcconn",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nextseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ackseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "run",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "start",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "stop",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "service",
        kind: FieldKind::Bool,
    },
];

/// Parses a `declat` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_declat_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Declat, "declat", FIELDS, input)
}
