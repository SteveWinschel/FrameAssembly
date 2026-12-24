//! IEEE 802.2 LLC / SNAP Raw Fallback (`llc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `llc` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `llc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dsap",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ssap",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "oui",
        kind: FieldKind::HexLen(3),
    },
    FieldSpec {
        name: "pid",
        kind: FieldKind::U16,
    },
];

/// Parses a `llc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_llc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Llc, "llc", FIELDS, input)
}
