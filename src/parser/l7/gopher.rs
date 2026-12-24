//! Gopher (`gopher`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gopher` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gopher`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "selector",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "directory",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "itemtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "display",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "serverhost",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "port",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "search",
        kind: FieldKind::Str,
    },
];

/// Parses a `gopher` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gopher_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gopher, "gopher", FIELDS, input)
}
