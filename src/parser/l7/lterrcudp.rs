//! 3GPP LTE RRC over UDP (`lterrcudp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lterrcudp` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lterrcudp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "uperbytes",
        kind: FieldKind::Hex,
    },
];

/// Parses a `lterrcudp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lterrcudp_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lterrcudp, "lterrcudp", FIELDS, input)
}
