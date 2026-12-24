//! ACME Certificate Automation (`acme`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `acme` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `acme`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "endpoint",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "alg",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "jwsbody",
        kind: FieldKind::Str,
    },
];

/// Parses a `acme` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_acme_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Acme, "acme", FIELDS, input)
}
