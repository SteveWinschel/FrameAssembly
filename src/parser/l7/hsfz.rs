//! BMW High-Speed Fahrzeugzugang (HSFZ) (`hsfz`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hsfz` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hsfz`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ctrlword",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcaddr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "targetaddr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "udsdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "idstr",
        kind: FieldKind::Str,
    },
];

/// Parses a `hsfz` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hsfz_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hsfz, "hsfz", FIELDS, input)
}
