//! Network Voice Protocol II (NVP-II) (`nvp2`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nvp2` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nvp2`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subcmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "samples",
        kind: FieldKind::Hex,
    },
];

/// Parses a `nvp2` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nvp2_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nvp2, "nvp2", FIELDS, input)
}
