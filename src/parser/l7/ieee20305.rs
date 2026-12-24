//! IEEE 2030.5 (Smart Energy Profile 2.0) (`ieee20305`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ieee20305` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ieee20305`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mediatype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sfdi",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "pollrate",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `ieee20305` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ieee20305_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ieee20305, "ieee20305", FIELDS, input)
}
