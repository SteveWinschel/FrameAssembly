//! RADIUS over TLS (RadSec) (`radsec`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `radsec` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `radsec`.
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
];

/// Parses a `radsec` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_radsec_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Radsec, "radsec", FIELDS, input)
}
