//! AUTOSAR UDP Network Management (`autosarnm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `autosarnm` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `autosarnm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nodeid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cbv",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "userdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `autosarnm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_autosarnm_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Autosarnm, "autosarnm", FIELDS, input)
}
