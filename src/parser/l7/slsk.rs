//! SoulSeek P2P Protocol (`slsk`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `slsk` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `slsk`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "clientver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "waitport",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "roomname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "chattext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "token",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "query",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `slsk` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_slsk_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Slsk, "slsk", FIELDS, input)
}
