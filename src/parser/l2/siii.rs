//! SERCOS III Industrial Ethernet (`siii`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `siii` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `siii`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mstctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "phase",
        kind: FieldKind::U8,
    },
];

/// Parses a `siii` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_siii_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Siii, "siii", FIELDS, input)
}
