//! ISO 8602 Connectionless Transport Protocol (CLTP) (`cltp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cltp` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cltp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "li",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tpdu",
        kind: FieldKind::U8,
    },
];

/// Parses a `cltp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cltp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cltp, "cltp", FIELDS, input)
}
