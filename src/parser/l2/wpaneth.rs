//! IEEE 802.15.4 over Ethernet (0x809A) (`wpaneth`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wpaneth` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wpaneth`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "fcf",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "macseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "panid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstshort",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcshort",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "macdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `wpaneth` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wpaneth_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wpaneth, "wpaneth", FIELDS, input)
}
