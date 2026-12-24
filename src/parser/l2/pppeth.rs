//! Raw PPP over Ethernet Type (0x880B) (`pppeth`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pppeth` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pppeth`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pppproto",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pppdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pppeth` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pppeth_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pppeth, "pppeth", FIELDS, input)
}
