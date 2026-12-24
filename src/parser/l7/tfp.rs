//! Tinkerforge Low-Level Protocol (TFP) (`tfp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tfp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tfp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tfpuid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tfplen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tfpseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "respexp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "authbit",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "oooptions",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "futureuse",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tfp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tfp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tfp, "tfp", FIELDS, input)
}
