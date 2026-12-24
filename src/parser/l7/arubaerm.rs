//! Aruba Encapsulated Remote Mirroring (`arubaerm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `arubaerm` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `arubaerm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tssec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tsusec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "incllen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "origlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rawframe",
        kind: FieldKind::Hex,
    },
];

/// Parses a `arubaerm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_arubaerm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Arubaerm, "arubaerm", FIELDS, input)
}
