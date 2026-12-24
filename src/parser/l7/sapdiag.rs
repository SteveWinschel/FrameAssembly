//! SAP Diag Protocol (SAP GUI) (`sapdiag`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sapdiag` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sapdiag`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "comflag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "modestat",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "errno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msginfo",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgrc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "compress",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nilength",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dpheader",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "stepid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "usercmd",
        kind: FieldKind::Hex,
    },
];

/// Parses a `sapdiag` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sapdiag_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sapdiag, "sapdiag", FIELDS, input)
}
