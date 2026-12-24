//! Synergy / Barrier KVM Sharing Protocol (`synergy`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `synergy` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `synergy`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "majorver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "minorver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "clientname",
        kind: FieldKind::Str,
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
        name: "keyid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "keymask",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "button",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clipdata",
        kind: FieldKind::Str,
    },
];

/// Parses a `synergy` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_synergy_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Synergy, "synergy", FIELDS, input)
}
