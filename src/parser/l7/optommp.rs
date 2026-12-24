//! Opto 22 OptoMMP Memory Map Protocol (`optommp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `optommp` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `optommp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "destid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstoffset",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `optommp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_optommp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Optommp, "optommp", FIELDS, input)
}
