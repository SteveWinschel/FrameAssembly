//! 3GPP Nb Interface RTP Multiplex (`nbrtpmux`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nbrtpmux` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nbrtpmux`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "compressed",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "muxdstport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "muxsrcport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rtpdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `nbrtpmux` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nbrtpmux_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nbrtpmux, "nbrtpmux", FIELDS, input)
}
