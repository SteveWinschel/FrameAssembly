//! FOUNDATION Fieldbus HSE (`ff`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ff` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ff`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opts",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protoid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgclass",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "confirmed",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "service",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fdaaddr",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "invokeid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "extctrl",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U8,
    },
];

/// Parses a `ff` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ff_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ff, "ff", FIELDS, input)
}
