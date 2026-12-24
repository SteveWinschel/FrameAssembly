//! HAProxy PROXY Protocol (v1/v2) (`proxy`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `proxy` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `proxy`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "family",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "proto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "dstip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "srcportnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstportnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
];

/// Parses a `proxy` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_proxy_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Proxy, "proxy", FIELDS, input)
}
