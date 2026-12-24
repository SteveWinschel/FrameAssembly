//! Quake II Network Protocol (`quake2`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `quake2` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `quake2`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "connectionless",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "cmdtext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "qseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "qrel",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "qack",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "qackrel",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "qport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "userinfo",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "challenge",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `quake2` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_quake2_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Quake2, "quake2", FIELDS, input)
}
