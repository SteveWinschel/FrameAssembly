//! IEEE 802a OUI Extended EtherType (`ieee802a`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ieee802a` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ieee802a`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "oui",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "pid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "bodylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tag",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "padbyte",
        kind: FieldKind::U8,
    },
];

/// Parses a `ieee802a` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ieee802a_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ieee802a, "ieee802a", FIELDS, input)
}
