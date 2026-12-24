//! ITU-T Q.2110 SSCOP over UDP (`sscop`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sscop` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sscop`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "mr",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `sscop` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sscop_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sscop, "sscop", FIELDS, input)
}
