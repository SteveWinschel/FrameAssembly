//! Cisco MDS Switch Header (MDSHDR) (`mdshdr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mdshdr` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mdshdr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sofbits",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstidx",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcidx",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "vsan",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rctl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "did",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fctype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "oxid",
        kind: FieldKind::U16,
    },
];

/// Parses a `mdshdr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mdshdr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mdshdr, "mdshdr", FIELDS, input)
}
