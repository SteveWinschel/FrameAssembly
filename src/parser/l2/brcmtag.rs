//! Broadcom Switch Tag Protocol (BRCM-Tag) (`brcmtag`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `brcmtag` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `brcmtag`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tcval",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "te",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ts",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "dstportmap",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcportid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reason",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mirror",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "padbyte",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
];

/// Parses a `brcmtag` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_brcmtag_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Brcmtag, "brcmtag", FIELDS, input)
}
