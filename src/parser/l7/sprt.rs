//! ITU-T V.150.1 Simple Packet Relay Transport (SPRT) (`sprt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sprt` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sprt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ssid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tchan",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "noa",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `sprt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sprt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sprt, "sprt", FIELDS, input)
}
