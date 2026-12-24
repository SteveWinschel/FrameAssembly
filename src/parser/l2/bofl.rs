//! Wellfleet / Nortel Breath of Life (0x8102) (`bofl`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bofl` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bofl`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pdu",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
];

/// Parses a `bofl` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bofl_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bofl, "bofl", FIELDS, input)
}
