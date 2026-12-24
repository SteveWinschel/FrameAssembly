//! WiMAX MAC-PHY over Ethernet (NWGI) (`wimaxmacphy`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wimaxmacphy` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wimaxmacphy`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "entityid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `wimaxmacphy` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wimaxmacphy_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wimaxmacphy, "wimaxmacphy", FIELDS, input)
}
