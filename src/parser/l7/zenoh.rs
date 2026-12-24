//! Eclipse Zenoh v1 Wire Protocol (`zenoh`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zenoh` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zenoh`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "zid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "whatami",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "exprid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "keyexpr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "encoding",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "payloaddata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `zenoh` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zenoh_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zenoh, "zenoh", FIELDS, input)
}
