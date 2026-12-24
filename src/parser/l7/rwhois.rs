//! Referral Whois (RWhois v1.5) (`rwhois`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rwhois` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rwhois`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "directive",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "query",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "objclass",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "autharea",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "limit",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "referral",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Str,
    },
];

/// Parses a `rwhois` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rwhois_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rwhois, "rwhois", FIELDS, input)
}
