//! AUTOSAR Diagnostic Log and Trace (`dlt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dlt` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dlt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "htyp",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mcnt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ecuid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msin",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "noar",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "appid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ctxid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dlt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dlt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dlt, "dlt", FIELDS, input)
}
