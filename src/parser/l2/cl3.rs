//! CableLabs Layer-3 Protocol (CL3, 0xB4E3) (`cl3`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cl3` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cl3`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cl3data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `cl3` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cl3_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cl3, "cl3", FIELDS, input)
}
