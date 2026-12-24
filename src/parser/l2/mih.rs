//! IEEE 802.21 Media Independent Handover (MIH) (`mih`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mih` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mih`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ackreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ackrsp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "uir",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "mflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "fn",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "aid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tlvtype",
        kind: FieldKind::U8,
    },
];

/// Parses a `mih` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mih_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mih, "mih", FIELDS, input)
}
