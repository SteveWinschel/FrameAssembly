//! IBM SNA over Ethernet (0x80D5) (`snaeth`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `snaeth` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `snaeth`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "snalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "padbyte",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dsap",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ssap",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ctrl",
        kind: FieldKind::U8,
    },
];

/// Parses a `snaeth` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_snaeth_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Snaeth, "snaeth", FIELDS, input)
}
