//! X.25 over IEEE 802.2 LLC (SAP 0x7E) (`x25llc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `x25llc` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `x25llc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "gfi",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lcn",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "x25data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `x25llc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_x25llc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::X25llc, "x25llc", FIELDS, input)
}
