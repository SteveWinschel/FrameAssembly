//! Find Identification of Network Devices (`findnd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `findnd` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `findnd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "targethw",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "targettype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "targetpos",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "literalname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mfgcode",
        kind: FieldKind::U16,
    },
];

/// Parses a `findnd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_findnd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Findnd, "findnd", FIELDS, input)
}
