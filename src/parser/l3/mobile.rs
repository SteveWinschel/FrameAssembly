//! IP Mobility Minimal Encapsulation (RFC 2004) (`mobile`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mobile` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mobile`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "proto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcpresent",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "origdst",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "origsrc",
        kind: FieldKind::Ip,
    },
];

/// Parses a `mobile` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mobile_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mobile, "mobile", FIELDS, input)
}
