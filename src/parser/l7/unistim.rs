//! Nortel/Avaya UNISTIM IP Phone Protocol (`unistim`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `unistim` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `unistim`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "add",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `unistim` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_unistim_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Unistim, "unistim", FIELDS, input)
}
