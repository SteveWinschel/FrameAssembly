//! Novell Internetwork Packet Exchange (IPX) (`ipx`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipx` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipx`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "length",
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
        kind: FieldKind::Mac,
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
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "srcsock",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rip",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "sap",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "spx",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ncp",
        kind: FieldKind::Bool,
    },
];

/// Parses a `ipx` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipx_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipx, "ipx", FIELDS, input)
}
