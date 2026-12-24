//! NATO STANAG 5602 SIMPLE (`simple`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `simple` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `simple`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sync1",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sync2",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcnode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcsubnode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstnode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstsubnode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktsize",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `simple` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_simple_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Simple, "simple", FIELDS, input)
}
