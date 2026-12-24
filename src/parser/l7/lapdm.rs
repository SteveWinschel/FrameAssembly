//! GSM LAPDm Air Interface (via GSMTAP) (`lapdm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lapdm` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lapdm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "timeslot",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "arfcn",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "framenum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rawhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `lapdm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lapdm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lapdm, "lapdm", FIELDS, input)
}
