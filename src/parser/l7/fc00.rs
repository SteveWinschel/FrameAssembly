//! cjdns CryptoAuth (fc00) Handshake (`fc00`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fc00` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fc00`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessstate",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "authchal",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "pubkey",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `fc00` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fc00_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fc00, "fc00", FIELDS, input)
}
