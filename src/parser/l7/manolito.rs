//! Blubster/Piolet MANOLITO (`manolito`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `manolito` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `manolito`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcip",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "dstip",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "options",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "text",
        kind: FieldKind::Str,
    },
];

/// Parses a `manolito` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_manolito_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Manolito, "manolito", FIELDS, input)
}
