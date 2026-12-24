//! MPLS PW Ethernet No Control Word (RFC 4448) (`pwethnocw`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pwethnocw` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pwethnocw`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "label",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "innerframe",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pwethnocw` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pwethnocw_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pwethnocw, "pwethnocw", FIELDS, input)
}
