//! LCS Application Protocol (`lcsap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lcsap` and all 16 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lcsap`.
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
        name: "locreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "locabort",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "conoriented",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "conless",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "corrid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "imsi",
        kind: FieldKind::Str,
    },
];

/// Parses a `lcsap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lcsap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lcsap, "lcsap", FIELDS, input)
}
