//! M17 Amateur Radio Digital Voice (`m17`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `m17` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `m17`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "lichdst",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "lichsrc",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "typefield",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "framenum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "audio",
        kind: FieldKind::Hex,
    },
];

/// Parses a `m17` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_m17_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::M17, "m17", FIELDS, input)
}
