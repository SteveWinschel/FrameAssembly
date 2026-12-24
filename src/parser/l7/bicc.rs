//! Bearer Independent Call Control (`bicc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bicc` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bicc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rlc",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rel",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "acm",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "anm",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "iam",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "cpg",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cause",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optptr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "params",
        kind: FieldKind::Hex,
    },
];

/// Parses a `bicc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bicc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bicc, "bicc", FIELDS, input)
}
