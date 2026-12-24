//! AUTOSAR PDU Transport (`pdutransport`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pdutransport` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pdutransport`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pduid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pdutransport` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pdutransport_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pdutransport, "pdutransport", FIELDS, input)
}
