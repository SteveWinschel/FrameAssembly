//! AppleTalk Name Binding Protocol (over UDP) (`atnbp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `atnbp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `atnbp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "op",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "count",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "net",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "node",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "socket",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "enumerator",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "object",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "objtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "zone",
        kind: FieldKind::Str,
    },
];

/// Parses a `atnbp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_atnbp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Atnbp, "atnbp", FIELDS, input)
}
