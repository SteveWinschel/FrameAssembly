//! ZigBee IP Beacon (`zbipbeacon`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zbipbeacon` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zbipbeacon`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "protoid",
    kind: FieldKind::U8,
}];

/// Parses a `zbipbeacon` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zbipbeacon_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zbipbeacon, "zbipbeacon", FIELDS, input)
}
