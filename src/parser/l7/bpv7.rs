//! DTN Bundle Protocol v7 (`bpv7`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bpv7` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bpv7`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "srcnode",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "srcsvc",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "dstnode",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "dstsvc",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "reportnode",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "reportsvc",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "bundleflags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dtntime",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "lifetime",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "crctype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hexdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `bpv7` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bpv7_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bpv7, "bpv7", FIELDS, input)
}
