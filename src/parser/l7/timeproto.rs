//! Time Protocol (RFC 868) (`timeproto`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `timeproto` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `timeproto`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "timestamp",
    kind: FieldKind::U32,
}];

/// Parses a `timeproto` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_timeproto_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Timeproto, "timeproto", FIELDS, input)
}
