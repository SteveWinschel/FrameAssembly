//! FiveCo Legacy Register Access Protocol (`fivecolegacy`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fivecolegacy` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fivecolegacy`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "fct",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "regid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "header",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
];

/// Parses a `fivecolegacy` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fivecolegacy_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fivecolegacy, "fivecolegacy", FIELDS, input)
}
