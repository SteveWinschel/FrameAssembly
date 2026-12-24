//! Kyoto Tycoon Binary Protocol (`kt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `kt` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `kt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "replication",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "playscript",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "setbulk",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "removebulk",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "getbulk",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "magic",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ts",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "sid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "key",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "value",
        kind: FieldKind::Str,
    },
];

/// Parses a `kt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_kt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Kt, "kt", FIELDS, input)
}
