//! Cell Broadcast Service Protocol (`cbsp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cbsp` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cbsp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "reset",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "resetcomplete",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "keepalive",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "keepalivecomp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "writereplace",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "kill",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "loadquery",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgstatus",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "restart",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "failure",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "repperiod",
        kind: FieldKind::U8,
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

/// Parses a `cbsp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cbsp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cbsp, "cbsp", FIELDS, input)
}
