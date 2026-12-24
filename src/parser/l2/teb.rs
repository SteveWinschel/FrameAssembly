//! Transparent Ethernet Bridging Frame (0x6558) (`teb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `teb` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `teb`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "innerframe",
    kind: FieldKind::Hex,
}];

/// Parses a `teb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_teb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Teb, "teb", FIELDS, input)
}
