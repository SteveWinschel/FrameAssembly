//! DEC MOP Dump/Load Service (0x6001) (`mopdl`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mopdl` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mopdl`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "moplen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mopfunc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mopdev",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mopver",
        kind: FieldKind::U8,
    },
];

/// Parses a `mopdl` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mopdl_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mopdl, "mopdl", FIELDS, input)
}
