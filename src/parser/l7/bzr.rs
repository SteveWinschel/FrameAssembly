//! Bazaar Smart Protocol (`bzr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bzr` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bzr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "banner",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "headers",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bodykind",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "arg",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "branch",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bzrver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "isresp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bytelen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bodydata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "endmarker",
        kind: FieldKind::Bool,
    },
];

/// Parses a `bzr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bzr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bzr, "bzr", FIELDS, input)
}
