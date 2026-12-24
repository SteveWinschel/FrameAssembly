//! Tor Link/OR Cell Protocol (v4+) (`tor`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tor` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tor`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "circid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "linkver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cellbody",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tor` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tor_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tor, "tor", FIELDS, input)
}
