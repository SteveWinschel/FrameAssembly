//! Avaya/Nortel Virtual LACP (0x8103) (`vlacp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vlacp` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vlacp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "holdtime",
        kind: FieldKind::U16,
    },
];

/// Parses a `vlacp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vlacp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vlacp, "vlacp", FIELDS, input)
}
