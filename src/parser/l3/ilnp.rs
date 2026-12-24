//! Identifier-Locator Network Protocol (IPv6 Nonce) (`ilnp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ilnp` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ilnp`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "nonce",
    kind: FieldKind::Hex,
}];

/// Parses a `ilnp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ilnp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ilnp, "ilnp", FIELDS, input)
}
