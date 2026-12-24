//! Space Communications Protocol Standards NP (SCPS-NP) (`scps`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `scps` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `scps`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "vpi",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "plen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tpid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "control",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bqos",
        kind: FieldKind::U8,
    },
];

/// Parses a `scps` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_scps_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Scps, "scps", FIELDS, input)
}
