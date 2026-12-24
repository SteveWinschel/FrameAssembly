//! Valve Source Engine Query (A2S) (`a2s`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `a2s` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `a2s`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "payloadstr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "challenge",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "protocol",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mapname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "players",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "maxplayers",
        kind: FieldKind::U8,
    },
];

/// Parses a `a2s` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_a2s_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::A2s, "a2s", FIELDS, input)
}
