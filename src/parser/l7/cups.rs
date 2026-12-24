//! CUPS Browsing Protocol (`cups`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cups` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cups`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ptype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "state",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "location",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "info",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "makemodel",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "lease",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "jobcount",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "accepting",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "shared",
        kind: FieldKind::Bool,
    },
];

/// Parses a `cups` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cups_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cups, "cups", FIELDS, input)
}
