//! Tibia MMORPG Protocol (`tibia`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tibia` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tibia`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "oscode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "clientver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "datsig",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sprsig",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "picsig",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "adler32",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "useadler",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "account",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "charname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tibia` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tibia_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tibia, "tibia", FIELDS, input)
}
