//! TCP Encapsulation of IPsec Packets (`tcpencap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tcpencap` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tcpencap`.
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

/// Parses a `tcpencap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tcpencap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tcpencap, "tcpencap", FIELDS, input)
}
