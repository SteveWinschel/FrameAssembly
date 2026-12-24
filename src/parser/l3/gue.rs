//! Generic UDP Encapsulation (GUE) (`gue`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gue` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gue`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ctrl",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "hlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protoctype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "gueflags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "extdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `gue` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gue_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gue, "gue", FIELDS, input)
}
