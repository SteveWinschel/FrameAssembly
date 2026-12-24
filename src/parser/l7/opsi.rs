//! Open Policy Service Interface (OPSI) (`opsi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `opsi` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `opsi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "major",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "minor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hook",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nasip",
        kind: FieldKind::Ipv4,
    },
];

/// Parses a `opsi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_opsi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Opsi, "opsi", FIELDS, input)
}
