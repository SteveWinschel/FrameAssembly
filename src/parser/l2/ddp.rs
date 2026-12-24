//! AppleTalk Datagram Delivery Protocol (DDP) (`ddp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ddp` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ddp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hops",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstnet",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcnet",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstnode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcnode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstsock",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcsock",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ddptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rtmp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "nbp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "atp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "zip",
        kind: FieldKind::Bool,
    },
];

/// Parses a `ddp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ddp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ddp, "ddp", FIELDS, input)
}
