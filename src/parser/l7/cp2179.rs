//! CP2179 SCADA Protocol (`cp2179`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cp2179` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cp2179`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rtuaddr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "func",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "masteraddr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqframe",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `cp2179` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cp2179_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cp2179, "cp2179", FIELDS, input)
}
