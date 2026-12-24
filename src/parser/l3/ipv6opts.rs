//! IPv6 Destination Options Header (`ipv6opts`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipv6opts` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipv6opts`.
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
        name: "opttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ipv6opts` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipv6opts_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipv6opts, "ipv6opts", FIELDS, input)
}
