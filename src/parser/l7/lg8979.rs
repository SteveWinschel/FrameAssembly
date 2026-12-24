//! Landis & Gyr Telegyr 8979 (`lg8979`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lg8979` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lg8979`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "header",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rtuaddr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lastblock",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "funccode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "startpt",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "stoppt",
        kind: FieldKind::U16,
    },
];

/// Parses a `lg8979` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lg8979_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lg8979, "lg8979", FIELDS, input)
}
