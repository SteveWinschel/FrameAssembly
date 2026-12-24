//! Hotline Command-Response Transaction (`hcrt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hcrt` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hcrt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "addrmode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "discop",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "firsten",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lasten",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "respcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "adl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lastmsg",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "addr",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::U64,
    },
];

/// Parses a `hcrt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hcrt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hcrt, "hcrt", FIELDS, input)
}
