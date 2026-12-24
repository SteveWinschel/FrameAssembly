//! swIPe IP Security Protocol (`swipe`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `swipe` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `swipe`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "policyid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pktseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "auth",
        kind: FieldKind::Hex,
    },
];

/// Parses a `swipe` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_swipe_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Swipe, "swipe", FIELDS, input)
}
