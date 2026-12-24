//! OpenADR 2.0b / 3.0 (`openadr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `openadr` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `openadr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "method",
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
        name: "oadrmsg",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "venid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "vtnid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "eventid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `openadr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_openadr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Openadr, "openadr", FIELDS, input)
}
