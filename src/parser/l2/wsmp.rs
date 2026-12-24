//! WAVE Short Message Protocol (IEEE 1609.3 WSMP) (`wsmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wsmp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wsmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optind",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "tpid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "psid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "elemid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datarate",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "txpower",
        kind: FieldKind::I8,
    },
    FieldSpec {
        name: "wsmlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "wsmdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `wsmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wsmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wsmp, "wsmp", FIELDS, input)
}
