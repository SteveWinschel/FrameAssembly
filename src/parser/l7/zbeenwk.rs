//! ZigBee Network Layer (NWK) over ZEPv2 (`zbeenwk`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zbeenwk` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zbeenwk`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "panid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nwkfcf",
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
        name: "radius",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nwkseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nwkdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `zbeenwk` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zbeenwk_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zbeenwk, "zbeenwk", FIELDS, input)
}
