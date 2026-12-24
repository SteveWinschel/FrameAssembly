//! SICK CoLA B (Binary Sensor Command Language) (`sickcolab`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sickcolab` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sickcolab`.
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
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "badxor",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "index",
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
        name: "faultcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "raw",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "checksumxor",
        kind: FieldKind::U8,
    },
];

/// Parses a `sickcolab` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sickcolab_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sickcolab, "sickcolab", FIELDS, input)
}
