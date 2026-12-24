//! 6LoWPAN over Ethernet (0xA0ED) (`sixlowpaneth`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sixlowpaneth` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sixlowpaneth`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dispatch",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lpdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `sixlowpaneth` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sixlowpaneth_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sixlowpaneth, "sixlowpaneth", FIELDS, input)
}
