//! Amateur Radio AX.25 over IP (`ax25`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ax25` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ax25`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dstcall",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "dstssid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srccall",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "srcssid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "digicall",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "digissid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "digihbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "control",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ui",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "sabm",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ua",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "pid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "info",
        kind: FieldKind::Str,
    },
];

/// Parses a `ax25` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ax25_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ax25, "ax25", FIELDS, input)
}
