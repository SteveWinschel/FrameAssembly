//! Distributed Ruby (DRb) Protocol (`drb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `drb` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `drb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "reftag",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "arglen",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "block",
        kind: FieldKind::Hex,
    },
];

/// Parses a `drb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_drb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Drb, "drb", FIELDS, input)
}
