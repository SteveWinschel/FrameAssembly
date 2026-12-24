//! Gopher+ Extension Protocol (`gopherplus`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gopherplus` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gopherplus`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "selector",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "search",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "plusflag",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "itemtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "display",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "portnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "admin",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "views",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `gopherplus` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gopherplus_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gopherplus, "gopherplus", FIELDS, input)
}
