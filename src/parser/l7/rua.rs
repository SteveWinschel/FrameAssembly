//! RANAP User Adaptation (`rua`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rua` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rua`.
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
        name: "cndomain",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "contextid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "directxfer",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "disconnect",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "connless",
        kind: FieldKind::Flag,
    },
];

/// Parses a `rua` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rua_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rua, "rua", FIELDS, input)
}
