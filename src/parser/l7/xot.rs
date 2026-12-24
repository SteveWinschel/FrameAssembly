//! X.25 over TCP (XOT) (`xot`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xot` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xot`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "xotver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "gfilgn",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lcn",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pti",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cause",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "diag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "callreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "clearreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "restartreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "x25data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "xotlen",
        kind: FieldKind::U16,
    },
];

/// Parses a `xot` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xot_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xot, "xot", FIELDS, input)
}
