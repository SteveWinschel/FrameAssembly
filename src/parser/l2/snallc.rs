//! IBM SNA over IEEE 802.2 LLC (SAP 0x04) (`snallc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `snallc` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `snallc`.
const FIELDS: &[FieldSpec] = &[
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
    FieldSpec {
        name: "snadata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `snallc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_snallc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Snallc, "snallc", FIELDS, input)
}
