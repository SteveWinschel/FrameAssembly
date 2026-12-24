//! Fluentd Forward Protocol v1 (`fluentd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fluentd` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fluentd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "tag",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "evtime",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "record",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "chunk",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rawmp",
        kind: FieldKind::Hex,
    },
];

/// Parses a `fluentd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fluentd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fluentd, "fluentd", FIELDS, input)
}
