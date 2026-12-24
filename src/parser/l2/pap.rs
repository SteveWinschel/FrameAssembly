//! PPP Password Authentication Protocol (`pap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pap` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pap`.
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
        name: "peerid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "message",
        kind: FieldKind::Str,
    },
];

/// Parses a `pap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pap, "pap", FIELDS, input)
}
