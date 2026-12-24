//! PPP Challenge Handshake Authentication Protocol (`chap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `chap` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `chap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "value",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "peername",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "message",
        kind: FieldKind::Str,
    },
];

/// Parses a `chap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_chap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Chap, "chap", FIELDS, input)
}
