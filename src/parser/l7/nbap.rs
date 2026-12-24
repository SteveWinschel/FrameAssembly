//! UMTS Node B Application Part (`nbap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nbap` and all 16 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nbap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "initiating",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "success",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "unsuccess",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "proccode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "criticality",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "reset",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "errorind",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "setup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "setupresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "iebytes",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "cellsetup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "audit",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rlsetup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rlreconf",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rldelete",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "resstatus",
        kind: FieldKind::Flag,
    },
];

/// Parses a `nbap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nbap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nbap, "nbap", FIELDS, input)
}
