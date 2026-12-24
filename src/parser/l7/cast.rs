//! CAST Client Control Protocol (`cast`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cast` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cast`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "marker",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `cast` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cast_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cast, "cast", FIELDS, input)
}
