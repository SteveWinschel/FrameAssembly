//! 6LoWPAN over ZEPv2 / IEEE 802.15.4 (`sixlowpan`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sixlowpan` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sixlowpan`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "panid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dispatch",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hoplimit",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcv6",
        kind: FieldKind::Ipv6,
    },
    FieldSpec {
        name: "dstv6",
        kind: FieldKind::Ipv6,
    },
    FieldSpec {
        name: "innerdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `sixlowpan` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sixlowpan_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sixlowpan, "sixlowpan", FIELDS, input)
}
