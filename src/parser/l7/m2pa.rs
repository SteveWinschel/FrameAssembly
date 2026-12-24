//! MTP2 Peer-to-Peer Adaptation Layer (`m2pa`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `m2pa` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `m2pa`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "linkstatus",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "userdata",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "alignment",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "provingnormal",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "provingemergency",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ready",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "procoutage",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "procrecovered",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "busy",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "oos",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bsn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fsn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "statuscode",
        kind: FieldKind::U32,
    },
];

/// Parses a `m2pa` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_m2pa_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::M2pa, "m2pa", FIELDS, input)
}
