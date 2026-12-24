//! DNS over QUIC (DoQ) (`doq`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `doq` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `doq`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "quicver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dcid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "scid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "pktnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sni",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "alpn",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "qname",
        kind: FieldKind::Str,
    },
];

/// Parses a `doq` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_doq_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Doq, "doq", FIELDS, input)
}
