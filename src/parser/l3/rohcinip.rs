//! ROHC over IP/IPsec (RFC 5856/5858) (`rohcinip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rohcinip` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rohcinip`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "rohcpkt",
    kind: FieldKind::Hex,
}];

/// Parses a `rohcinip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rohcinip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rohcinip, "rohcinip", FIELDS, input)
}
