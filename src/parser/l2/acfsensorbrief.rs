//! IEEE 1722 ACF Sensor Brief (`acfsensorbrief`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `acfsensorbrief` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `acfsensorbrief`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "busid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgts",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "busdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `acfsensorbrief` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_acfsensorbrief_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Acfsensorbrief, "acfsensorbrief", FIELDS, input)
}
