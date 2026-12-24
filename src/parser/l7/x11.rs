//! X Window System Protocol v11 (X11) (`x11`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `x11` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `x11`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datafield",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqwords",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "winid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "parent",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "drawable",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "gcid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "xpos",
        kind: FieldKind::I16,
    },
    FieldSpec {
        name: "ypos",
        kind: FieldKind::I16,
    },
    FieldSpec {
        name: "width",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "height",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "atomname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bigendian",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `x11` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_x11_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::X11, "x11", FIELDS, input)
}
