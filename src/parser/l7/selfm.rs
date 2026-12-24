//! SEL Fast Meter Protocol (`selfm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `selfm` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `selfm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "funccode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "padbyte",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `selfm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_selfm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Selfm, "selfm", FIELDS, input)
}
