//! DECT-2020 New Radio (NR+) (`dectnr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dectnr` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dectnr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hdrfmt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lentype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "shortnwid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "macpdu",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dectnr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dectnr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dectnr, "dectnr", FIELDS, input)
}
