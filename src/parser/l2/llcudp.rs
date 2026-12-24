//! Cisco LLC-over-UDP Encapsulation (UDP 12000-12004) (`llcudp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `llcudp` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `llcudp`.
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
        name: "llcdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `llcudp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_llcudp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Llcudp, "llcudp", FIELDS, input)
}
