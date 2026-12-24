//! ISO 14229-1 Unified Diagnostic Services (UDS over DoIP ISO 13400-2) (`uds`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `uds` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `uds`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subfunc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sa",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ta",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `uds` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_uds_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Uds, "uds", FIELDS, input)
}
