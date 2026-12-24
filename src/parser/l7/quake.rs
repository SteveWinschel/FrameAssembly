//! Quake 1 Network Protocol (`quake`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `quake` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `quake`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "netflags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "control",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "reliable",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "eom",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "qcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "gamename",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "qver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "qseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "playeridx",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rulename",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `quake` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_quake_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Quake, "quake", FIELDS, input)
}
