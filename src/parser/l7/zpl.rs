//! Zebra Programming Language (ZPL II) (`zpl`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zpl` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zpl`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "x",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "y",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "font",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "height",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "width",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "text",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "qty",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "raw",
        kind: FieldKind::Str,
    },
];

/// Parses a `zpl` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zpl_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zpl, "zpl", FIELDS, input)
}
