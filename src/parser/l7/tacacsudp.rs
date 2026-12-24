//! Classic TACACS (RFC 1492, UDP 49) (`tacacsudp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tacacsudp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tacacsudp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "type",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "userlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "passlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reason",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "destaddr",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "destport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
];

/// Parses a `tacacsudp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tacacsudp_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tacacsudp, "tacacsudp", FIELDS, input)
}
