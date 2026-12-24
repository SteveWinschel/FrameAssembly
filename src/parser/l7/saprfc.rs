//! SAP RFC / Gateway Protocol (`saprfc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `saprfc` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `saprfc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "address",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "cancel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lu",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "tp",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "convid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "cmdapp",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "params",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "info",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U32,
    },
];

/// Parses a `saprfc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_saprfc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Saprfc, "saprfc", FIELDS, input)
}
