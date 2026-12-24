//! Tailscale Magicsock Disco Protocol (`tsdisco`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tsdisco` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tsdisco`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "senderkey",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tsdisco` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tsdisco_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tsdisco, "tsdisco", FIELDS, input)
}
