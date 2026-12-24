//! WAP Wireless Transaction Protocol (`wtp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wtp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wtp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "invoke",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "result",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ackpdu",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "abort",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "continue",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "gtr",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ttr",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rid",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "tid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tcl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "wspuri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "abortreason",
        kind: FieldKind::U8,
    },
];

/// Parses a `wtp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wtp, "wtp", FIELDS, input)
}
