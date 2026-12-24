//! DMTF DSP0236 Section 12 MCTP Control Message protocol (`msgtype = 0x00`) over LINUX_SLL2 (`mctpc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mctpc` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mctpc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dsteid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srceid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "dgram",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "instid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "compcode",
        kind: FieldKind::U8,
    },
];

/// Parses a `mctpc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mctpc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mctpc, "mctpc", FIELDS, input)
}
