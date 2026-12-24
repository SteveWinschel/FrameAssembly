//! Veritas Low Latency Transport (LLT) (`llt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `llt` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `llt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clusterid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nodeid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstnode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "linkid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ackseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "port",
        kind: FieldKind::U8,
    },
];

/// Parses a `llt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_llt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Llt, "llt", FIELDS, input)
}
