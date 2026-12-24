//! Spirent AX/4000 Test Block (`ax4000`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ax4000` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ax4000`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "portid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "chassis",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fill",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "index",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "crc",
        kind: FieldKind::U32,
    },
];

/// Parses a `ax4000` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ax4000_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ax4000, "ax4000", FIELDS, input)
}
