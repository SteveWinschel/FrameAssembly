//! Performance Co-Pilot Proxy (pmproxy) (`pmproxy`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pmproxy` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pmproxy`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "role",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "targethost",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "targetport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "crlf",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "banner",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "secure",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "authuser",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "raw",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "extras",
        kind: FieldKind::Str,
    },
];

/// Parses a `pmproxy` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pmproxy_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pmproxy, "pmproxy", FIELDS, input)
}
