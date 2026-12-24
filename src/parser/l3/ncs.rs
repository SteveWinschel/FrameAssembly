//! Novell Cluster Services (`ncs`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ncs` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ncs`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "rawbody",
    kind: FieldKind::Hex,
}];

/// Parses a `ncs` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ncs_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ncs, "ncs", FIELDS, input)
}
