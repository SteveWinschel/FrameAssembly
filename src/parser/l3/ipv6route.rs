//! IPv6 Routing Header (Non-SRv6 Types 0/2/3) (`ipv6route`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipv6route` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipv6route`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nxthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrextlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "segleft",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "addr",
        kind: FieldKind::Ip,
    },
];

/// Parses a `ipv6route` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipv6route_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipv6route, "ipv6route", FIELDS, input)
}
