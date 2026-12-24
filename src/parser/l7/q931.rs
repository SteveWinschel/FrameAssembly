//! ITU-T Q.931 over SCTP (`q931`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `q931` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `q931`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "callref",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "crflag",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "release",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "setup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "callproc",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "alerting",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "connect",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "disconnect",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "relcomp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cause",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ies",
        kind: FieldKind::Hex,
    },
];

/// Parses a `q931` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_q931_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Q931, "q931", FIELDS, input)
}
