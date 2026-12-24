//! ROS 1 TCPROS Transport Protocol (`tcpros`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tcpros` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tcpros`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "headerlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fieldlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "field",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tcpros` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tcpros_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tcpros, "tcpros", FIELDS, input)
}
