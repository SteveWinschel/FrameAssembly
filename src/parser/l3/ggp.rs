//! Gateway-to-Gateway Protocol (`ggp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ggp` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ggp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "updateseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ggpdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ggp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ggp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ggp, "ggp", FIELDS, input)
}
