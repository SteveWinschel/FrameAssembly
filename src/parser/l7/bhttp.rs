//! RFC 9292 Binary Representation of HTTP Messages (BHTTP over HTTP `message/bhttp`) (`bhttp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bhttp` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bhttp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "indeterminate",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "scheme",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "authority",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "path",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
];

/// Parses a `bhttp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bhttp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bhttp, "bhttp", FIELDS, input)
}
