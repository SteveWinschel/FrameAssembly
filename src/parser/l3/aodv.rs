//! Ad hoc On-Demand Distance Vector Routing (AODV) (`aodv`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `aodv` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `aodv`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rrep",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rerr",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rrepack",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hopcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rreqid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "dstseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "origip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "origseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lifetime",
        kind: FieldKind::U32,
    },
];

/// Parses a `aodv` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_aodv_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Aodv, "aodv", FIELDS, input)
}
