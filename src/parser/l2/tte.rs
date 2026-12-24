//! TTEthernet (SAE AS6802 Protocol Control Frame) (`tte`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tte` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tte`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "constfield",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ctid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cycle",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "membership",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "syncprio",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "syncdomain",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pcftype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "transclock",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "pad",
        kind: FieldKind::U16,
    },
];

/// Parses a `tte` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tte_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tte, "tte", FIELDS, input)
}
