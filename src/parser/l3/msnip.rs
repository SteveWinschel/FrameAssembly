//! Multicast Source Notification of Interest Protocol (`msnip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `msnip` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `msnip`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "msgtype",
    kind: FieldKind::U8,
}];

/// Parses a `msnip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_msnip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Msnip, "msnip", FIELDS, input)
}
