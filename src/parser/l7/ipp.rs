//! Internet Printing Protocol (IPP v2.0) (`ipp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ippmajor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ippminor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "charset",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "lang",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "printeruri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "jobname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "path",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "targethost",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "docformat",
        kind: FieldKind::Str,
    },
];

/// Parses a `ipp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipp, "ipp", FIELDS, input)
}
