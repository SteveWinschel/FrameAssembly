//! RFC 9458 Oblivious HTTP (OHTTP over HTTP `message/ohttp-req`) (`ohttp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ohttp` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ohttp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "keyid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "kem",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "kdf",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "aead",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "enc",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "keyconfig",
        kind: FieldKind::Flag,
    },
];

/// Parses a `ohttp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ohttp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ohttp, "ohttp", FIELDS, input)
}
