//! Local Mail Transfer Protocol (LMTP) (`lmtp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lmtp` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lmtp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "domain",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mailfrom",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rcptto",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "message",
        kind: FieldKind::Str,
    },
];

/// Parses a `lmtp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lmtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lmtp, "lmtp", FIELDS, input)
}
