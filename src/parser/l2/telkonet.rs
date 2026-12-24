//! Telkonet Powerline Protocol (0x88A1) (`telkonet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `telkonet` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `telkonet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tktype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tkdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `telkonet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_telkonet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Telkonet, "telkonet", FIELDS, input)
}
