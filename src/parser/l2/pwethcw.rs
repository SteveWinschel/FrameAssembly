//! MPLS PW Ethernet Control Word (RFC 4448/4385) (`pwethcw`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pwethcw` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pwethcw`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "label",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "frg",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cwlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cwseq",
        kind: FieldKind::U16,
    },
];

/// Parses a `pwethcw` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pwethcw_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pwethcw, "pwethcw", FIELDS, input)
}
