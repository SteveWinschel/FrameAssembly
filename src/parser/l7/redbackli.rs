//! Redback Lawful Intercept (`redbackli`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `redbackli` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `redbackli`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "avptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "avplen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "liid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sessid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dir",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `redbackli` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_redbackli_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Redbackli, "redbackli", FIELDS, input)
}
