//! DNSCrypt v2 Protocol (`dnscrypt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dnscrypt` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dnscrypt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "clientpk",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "boxdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "esversion",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "serialno",
        kind: FieldKind::U32,
    },
];

/// Parses a `dnscrypt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dnscrypt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dnscrypt, "dnscrypt", FIELDS, input)
}
