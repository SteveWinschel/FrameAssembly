//! Oracle / BEA Tuxedo ATMI (`tuxedo`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tuxedo` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tuxedo`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tuxedo` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tuxedo_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tuxedo, "tuxedo", FIELDS, input)
}
