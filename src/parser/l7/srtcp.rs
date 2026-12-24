//! Secure RTCP (RFC 3711 SRTCP) (`srtcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `srtcp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `srtcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "encrypted",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "index",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "mki",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "authtag",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `srtcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_srtcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Srtcp, "srtcp", FIELDS, input)
}
