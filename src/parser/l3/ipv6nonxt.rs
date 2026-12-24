//! IPv6 No Next Header (`ipv6nonxt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipv6nonxt` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipv6nonxt`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "data",
    kind: FieldKind::Hex,
}];

/// Parses a `ipv6nonxt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipv6nonxt_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipv6nonxt, "ipv6nonxt", FIELDS, input)
}
