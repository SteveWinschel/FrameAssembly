//! Banyan VINES over IEEE 802.2 LLC (SAP 0xBC) (`vinesllc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vinesllc` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vinesllc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "vproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `vinesllc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vinesllc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vinesllc, "vinesllc", FIELDS, input)
}
