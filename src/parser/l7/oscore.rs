//! RFC 8613 Object Security for Constrained RESTful Environments (OSCORE over CoAP) (`oscore`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `oscore` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `oscore`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "piv",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "kid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "kidctx",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ciphertext",
        kind: FieldKind::Hex,
    },
];

/// Parses a `oscore` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_oscore_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Oscore, "oscore", FIELDS, input)
}
