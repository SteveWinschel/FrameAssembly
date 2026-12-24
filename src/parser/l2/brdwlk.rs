//! Cisco Boardwalk Fibre Channel Encapsulation (`brdwlk`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `brdwlk` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `brdwlk`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vsan",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sof",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "eof",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rctl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "did",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fctype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "oxid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rxid",
        kind: FieldKind::U16,
    },
];

/// Parses a `brdwlk` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_brdwlk_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Brdwlk, "brdwlk", FIELDS, input)
}
