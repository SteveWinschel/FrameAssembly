//! QuakeWorld Network Protocol (`quakeworld`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `quakeworld` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `quakeworld`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "connectionless",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "svcbyte",
        kind: FieldKind::U8,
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
        name: "cmdtext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "userinfo",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `quakeworld` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_quakeworld_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Quakeworld, "quakeworld", FIELDS, input)
}
