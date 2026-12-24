//! ECHONET Lite Smart Home/Energy (`echonetlite`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `echonetlite` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `echonetlite`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ehd1",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ehd2",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seoj",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "deoj",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "esv",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "epc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "edt",
        kind: FieldKind::Hex,
    },
];

/// Parses a `echonetlite` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_echonetlite_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Echonetlite, "echonetlite", FIELDS, input)
}
