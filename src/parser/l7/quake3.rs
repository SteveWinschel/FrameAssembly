//! Quake III Arena Network Protocol (`quake3`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `quake3` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `quake3`.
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
        name: "q3marker",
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
        name: "userinfo",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `quake3` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_quake3_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Quake3, "quake3", FIELDS, input)
}
