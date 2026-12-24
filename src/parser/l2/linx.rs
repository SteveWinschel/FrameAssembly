//! ENEA LINX Inter-Process Communication (0x8911) (`linx`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `linx` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `linx`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hdrword",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "linxdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `linx` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_linx_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Linx, "linx", FIELDS, input)
}
