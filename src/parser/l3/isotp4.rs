//! ISO Transport Protocol Class 4 (ISO-TP4) (`isotp4`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `isotp4` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `isotp4`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "li",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tpducode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstref",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcref",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tpdunr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
];

/// Parses a `isotp4` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_isotp4_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Isotp4, "isotp4", FIELDS, input)
}
