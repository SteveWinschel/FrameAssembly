//! PacketCable Lawful Intercept (PCLI) (`pcli`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pcli` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pcli`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cccid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pcli` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pcli_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pcli, "pcli", FIELDS, input)
}
