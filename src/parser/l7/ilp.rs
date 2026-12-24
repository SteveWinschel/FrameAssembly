//! OMA Internal Location Protocol (`ilp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ilp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ilp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "major",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "minor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "servind",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "preq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pres",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pinit",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ppos",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pend",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pdubytes",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ilp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ilp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ilp, "ilp", FIELDS, input)
}
