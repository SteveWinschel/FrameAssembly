//! Gemini Protocol (TLS 1.3 ALPN) (`gemini`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gemini` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gemini`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sni",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "alpn",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "recordversion",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "handshakeversion",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ciphersuite",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "meta",
        kind: FieldKind::Str,
    },
];

/// Parses a `gemini` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gemini_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gemini, "gemini", FIELDS, input)
}
