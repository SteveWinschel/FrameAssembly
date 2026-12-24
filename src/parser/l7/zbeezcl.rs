//! ZigBee Cluster Library (ZCL) (`zbeezcl`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zbeezcl` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zbeezcl`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "panid",
        kind: FieldKind::U16,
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
        name: "zclfc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "zclseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "zclcmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "attrid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "zcldata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `zbeezcl` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zbeezcl_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zbeezcl, "zbeezcl", FIELDS, input)
}
