//! IBM Remote Program Load over LLC (SAP 0xFC) (`rplllc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rplllc` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rplllc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rpllen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rplcmd",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rpldata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `rplllc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rplllc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rplllc, "rplllc", FIELDS, input)
}
