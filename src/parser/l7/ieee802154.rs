//! IEEE 802.15.4 MAC over ZEPv2 (`ieee802154`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ieee802154` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ieee802154`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lqi",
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
        name: "fcf",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "macseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "macdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ieee802154` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ieee802154_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ieee802154, "ieee802154", FIELDS, input)
}
