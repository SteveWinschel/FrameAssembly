//! SICK CoLA A (ASCII Sensor Command Language) (`sickcolaa`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sickcolaa` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sickcolaa`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmdtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "args",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "index",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "stx",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "etx",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "faultcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "userlevel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "passwordhash",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "raw",
        kind: FieldKind::Str,
    },
];

/// Parses a `sickcolaa` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sickcolaa_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sickcolaa, "sickcolaa", FIELDS, input)
}
