//! MPEG-2 Transport Stream (ISO/IEC 13818-1) (`mp2t`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mp2t` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mp2t`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "syncbyte",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tei",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "pusi",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "prio",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "pid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "scrambling",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "afc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fillbyte",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `mp2t` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mp2t_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mp2t, "mp2t", FIELDS, input)
}
