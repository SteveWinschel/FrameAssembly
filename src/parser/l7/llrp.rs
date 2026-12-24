//! EPCglobal Low Level Reader Protocol (`llrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `llrp` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `llrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "keepalive",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "keepaliveack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "getreadercaps",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "getreaderconf",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "setreaderconf",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "addrospec",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "enablerospec",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "startrospec",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "stoprospec",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "readernotify",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "roaccessrpt",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U32,
    },
];

/// Parses a `llrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_llrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Llrp, "llrp", FIELDS, input)
}
