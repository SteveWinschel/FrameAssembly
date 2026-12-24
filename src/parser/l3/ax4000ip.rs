//! AX/4000 Test Block (`ax4000ip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ax4000ip` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ax4000ip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "chass",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "portnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "index",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tstmp",
        kind: FieldKind::U32,
    },
];

/// Parses a `ax4000ip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ax4000ip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ax4000ip, "ax4000ip", FIELDS, input)
}
