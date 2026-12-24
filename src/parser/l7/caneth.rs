//! Controller Area Network over Ethernet (`caneth`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `caneth` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `caneth`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "frames",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "options",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `caneth` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_caneth_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Caneth, "caneth", FIELDS, input)
}
