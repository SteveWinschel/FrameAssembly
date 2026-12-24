//! Dearborn Group Gryphon Protocol (`gryphon`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gryphon` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gryphon`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "srcunit",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcchan",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstunit",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstchan",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "frametype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "context",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `gryphon` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gryphon_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gryphon, "gryphon", FIELDS, input)
}
