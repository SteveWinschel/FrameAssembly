//! ZigBee Application Support Layer (APS) (`zbeeaps`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zbeeaps` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zbeeaps`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "panid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nwkdst",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nwksrc",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "apsfcf",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstep",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clusterid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "profileid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcep",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "apscnt",
        kind: FieldKind::U8,
    },
];

/// Parses a `zbeeaps` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zbeeaps_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zbeeaps, "zbeeaps", FIELDS, input)
}
