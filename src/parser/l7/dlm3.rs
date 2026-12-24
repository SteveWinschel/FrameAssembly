//! Linux Distributed Lock Manager v3 (`dlm3`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dlm3` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dlm3`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "majorver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "minorver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "lockspace",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "nodeid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pad",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstnodeid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lkid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "remid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dlm3` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dlm3_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dlm3, "dlm3", FIELDS, input)
}
