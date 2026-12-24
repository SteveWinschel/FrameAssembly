//! IPv6 Fragment Header (`ipv6frag`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipv6frag` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipv6frag`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nxthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "offset",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "resbits",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "morefrags",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "fragid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fragdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ipv6frag` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipv6frag_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipv6frag, "ipv6frag", FIELDS, input)
}
