//! IEC 61162-450 Maritime Lightweight Ethernet (LWE) (`iec61162450`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iec61162450` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iec61162450`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "token",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "srctag",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "dsttag",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "lineno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "grpcount",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sentence",
        kind: FieldKind::Str,
    },
];

/// Parses a `iec61162450` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iec61162450_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iec61162450, "iec61162450", FIELDS, input)
}
