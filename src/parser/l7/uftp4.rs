//! UFTP v4 Multicast File Transfer (`uftp4`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `uftp4` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `uftp4`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "func",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "uftpseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "groupid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "groupinst",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "grtt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "groupsize",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "robust",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cctype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `uftp4` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_uftp4_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Uftp4, "uftp4", FIELDS, input)
}
