//! On-Demand Mail Relay (ODMR) (`odmr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `odmr` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `odmr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "domain",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mechanism",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "authdata",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "message",
        kind: FieldKind::Str,
    },
];

/// Parses a `odmr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_odmr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Odmr, "odmr", FIELDS, input)
}
