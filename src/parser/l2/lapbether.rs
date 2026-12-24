//! LAPB over Ethernet (0x6000) (`lapbether`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lapbether` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lapbether`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "lapblen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "addr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lapbdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `lapbether` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lapbether_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lapbether, "lapbether", FIELDS, input)
}
