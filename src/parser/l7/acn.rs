//! Architecture for Control Networks (sACN/SDT) (`acn`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `acn` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `acn`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "preamble",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "postamble",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "acnpid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdulen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "vector",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `acn` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_acn_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Acn, "acn", FIELDS, input)
}
