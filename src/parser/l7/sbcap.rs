//! SBc Application Part (`sbcap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sbcap` and all 16 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sbcap`.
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
        name: "writereplace",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "stopwarning",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pwscancel",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pwsrestart",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "serialnum",
        kind: FieldKind::U16,
    },
];

/// Parses a `sbcap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sbcap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sbcap, "sbcap", FIELDS, input)
}
