//! MPLS-TP Management Communication Channel (G-ACh 0x0001) (`mplsmcc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mplsmcc` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mplsmcc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "achver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mccdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `mplsmcc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mplsmcc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mplsmcc, "mplsmcc", FIELDS, input)
}
