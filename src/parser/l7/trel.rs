//! Thread Radio Encapsulation Link (TREL) (`trel`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `trel` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `trel`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ackreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "type",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "panid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "packetno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcaddr",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "dstaddr",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `trel` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_trel_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Trel, "trel", FIELDS, input)
}
