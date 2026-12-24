//! UDP Encapsulation of IPsec Packets (NAT-T) (`udpencap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `udpencap` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `udpencap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "spi",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seq",
        kind: FieldKind::U32,
    },
];

/// Parses a `udpencap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_udpencap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Udpencap, "udpencap", FIELDS, input)
}
