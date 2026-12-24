//! Raw IPv4/IPv6 Experimental Payload Fallback (`rawip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rawip` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rawip`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "proto",
    kind: FieldKind::U8,
}];

/// Parses a `rawip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rawip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rawip, "rawip", FIELDS, input)
}
