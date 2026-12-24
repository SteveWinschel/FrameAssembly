//! Service Area Broadcast Protocol (`sabp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sabp` and all 16 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sabp`.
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
        name: "kill",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "loadstatus",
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
];

/// Parses a `sabp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sabp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sabp, "sabp", FIELDS, input)
}
