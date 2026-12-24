//! Inter-Asterisk eXchange v2 (`iax2`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iax2` and all 16 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iax2`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "poke",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "newcall",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "accept",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "hangup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ackframe",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ping",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pong",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "regreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "mini",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "srccall",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstcall",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "oseqno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "iseqno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "frametype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subclass",
        kind: FieldKind::U8,
    },
];

/// Parses a `iax2` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iax2_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iax2, "iax2", FIELDS, input)
}
