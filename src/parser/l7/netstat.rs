//! Network Status (NETSTAT) (`netstat`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `netstat` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `netstat`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "response",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "proto",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "localaddr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "remoteaddr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "state",
        kind: FieldKind::Str,
    },
];

/// Parses a `netstat` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_netstat_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Netstat, "netstat", FIELDS, input)
}
