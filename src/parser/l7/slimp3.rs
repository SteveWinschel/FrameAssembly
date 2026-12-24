//! SliMP3 / Squeezebox Streaming Protocol (`slimp3`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `slimp3` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `slimp3`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "deviceid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "revision",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "macaddr",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "ircode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "irtime",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "irformat",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "displaytext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "streamctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dataseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `slimp3` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_slimp3_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Slimp3, "slimp3", FIELDS, input)
}
