//! Raw Ethernet II Frame Fallback (`eth`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `eth` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `eth`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "ethertype",
    kind: FieldKind::RangeU64(0x0600, 0xFFFF),
}];

/// Parses a `eth` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_eth_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Eth, "eth", FIELDS, input)
}
