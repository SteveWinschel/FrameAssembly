//! Legacy Skype Protocol (`skype`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `skype` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `skype`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "somid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "somtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "iv",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "crc",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `skype` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_skype_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Skype, "skype", FIELDS, input)
}
