//! Mesh Link Establishment (Thread / OpenThread) (`mle`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mle` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mle`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sechdr",
        kind: FieldKind::U8,
    },
];

/// Parses a `mle` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mle_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mle, "mle", FIELDS, input)
}
