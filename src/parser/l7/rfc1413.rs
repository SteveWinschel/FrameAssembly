//! Identification Protocol (IDENT/AUTH) (`rfc1413`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rfc1413` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rfc1413`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "serverport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "clientport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "resptype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ostype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "userid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "errortype",
        kind: FieldKind::Str,
    },
];

/// Parses a `rfc1413` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rfc1413_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rfc1413, "rfc1413", FIELDS, input)
}
