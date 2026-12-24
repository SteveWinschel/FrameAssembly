//! TURN ChannelData Framing (RFC 8656) (`turnchannel`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `turnchannel` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `turnchannel`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "channel",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `turnchannel` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_turnchannel_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Turnchannel, "turnchannel", FIELDS, input)
}
