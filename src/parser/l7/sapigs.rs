//! SAP Internet Graphic Server (SAP IGS) (`sapigs`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sapigs` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sapigs`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "function",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "listener",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "igsid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "pcodepage",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "codepage",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "mode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "returncode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tables",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "nilength",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Str,
    },
];

/// Parses a `sapigs` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sapigs_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sapigs, "sapigs", FIELDS, input)
}
