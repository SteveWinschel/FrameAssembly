//! Novell IPX over IEEE 802.2 LLC (SAP 0xE0) (`ipxllc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipxllc` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipxllc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ipxlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hops",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstnet",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstsock",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcnet",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcsock",
        kind: FieldKind::U16,
    },
];

/// Parses a `ipxllc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipxllc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipxllc, "ipxllc", FIELDS, input)
}
