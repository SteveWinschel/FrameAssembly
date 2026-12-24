//! Multiplexing Protocol (IEN 90 MUX) (`mux`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mux` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mux`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "proto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
];

/// Parses a `mux` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mux_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mux, "mux", FIELDS, input)
}
