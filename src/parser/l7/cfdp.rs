//! CCSDS File Delivery Protocol (`cfdp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cfdp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cfdp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "direction",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "transmode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "crcflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "pdulen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcentity",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "dstentity",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "txseq",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "directive",
        kind: FieldKind::U8,
    },
];

/// Parses a `cfdp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cfdp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cfdp, "cfdp", FIELDS, input)
}
