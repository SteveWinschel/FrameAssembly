//! WAP Wireless Session Protocol (`wsp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wsp` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wsp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "get",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "post",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "reply",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "connect",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "connectreply",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "disconnect",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "push",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "contenttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `wsp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wsp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wsp, "wsp", FIELDS, input)
}
