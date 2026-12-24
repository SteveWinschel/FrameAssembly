//! Project Haystack 4 HTTP API (`haystack`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `haystack` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `haystack`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "op",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "expr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "zincbody",
        kind: FieldKind::Str,
    },
];

/// Parses a `haystack` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_haystack_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Haystack, "haystack", FIELDS, input)
}
