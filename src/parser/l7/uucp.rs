//! UUCP Network Daemon (uucpd) (`uucp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `uucp` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `uucp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "shere",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "system",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "protocol",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "login",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
];

/// Parses a `uucp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_uucp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Uucp, "uucp", FIELDS, input)
}
