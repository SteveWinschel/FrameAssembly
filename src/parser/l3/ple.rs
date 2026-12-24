//! Private Line Emulation / BIT-EMU (`ple`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ple` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ple`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pfn",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rsv",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "frg",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cwlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cwseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bitstream",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ple` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ple_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ple, "ple", FIELDS, input)
}
