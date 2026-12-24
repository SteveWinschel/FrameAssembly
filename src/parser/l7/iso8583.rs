//! ISO 8583-1 Financial Card Message (`iso8583`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iso8583` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iso8583`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mti",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bitmap1",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bitmap2",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "fields",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bigendian",
        kind: FieldKind::Bool,
    },
];

/// Parses a `iso8583` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iso8583_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iso8583, "iso8583", FIELDS, input)
}
