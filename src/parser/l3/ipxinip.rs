//! IPX-in-IP Encapsulation (`ipxinip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipxinip` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipxinip`.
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
        name: "dstnode",
        kind: FieldKind::Hex,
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
        name: "srcnode",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "srcsock",
        kind: FieldKind::U16,
    },
];

/// Parses a `ipxinip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipxinip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipxinip, "ipxinip", FIELDS, input)
}
