//! Smart Message Language (SML) (`sml`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sml` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sml`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "esc",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "groupno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "crc",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `sml` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sml_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sml, "sml", FIELDS, input)
}
