//! Apache JServ Protocol v1.3 (`ajp13`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ajp13` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ajp13`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "method",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "httpver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "remoteaddr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "remotehost",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "servername",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "serverport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "isssl",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "hdrcount",
        kind: FieldKind::U16,
    },
];

/// Parses a `ajp13` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ajp13_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ajp13, "ajp13", FIELDS, input)
}
