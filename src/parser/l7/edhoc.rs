//! RFC 9528 Ephemeral Diffie-Hellman Over COSE (EDHOC over CoAP) (`edhoc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `edhoc` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `edhoc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "suite",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "gx",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "cid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "prependtrue",
        kind: FieldKind::Flag,
    },
];

/// Parses a `edhoc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_edhoc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Edhoc, "edhoc", FIELDS, input)
}
