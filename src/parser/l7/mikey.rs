//! Multimedia Internet KEYing (MIKEY) (`mikey`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mikey` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mikey`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datatype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nextpayload",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "prffunc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "csbid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cscount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "csmaptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "ssrccount",
        kind: FieldKind::U8,
    },
];

/// Parses a `mikey` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mikey_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mikey, "mikey", FIELDS, input)
}
