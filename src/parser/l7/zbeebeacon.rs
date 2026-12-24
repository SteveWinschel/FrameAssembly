//! ZigBee Beacon Frame (`zbeebeacon`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zbeebeacon` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zbeebeacon`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "panid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcshort",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "superframe",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "stackprof",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "epid",
        kind: FieldKind::Hex,
    },
];

/// Parses a `zbeebeacon` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zbeebeacon_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zbeebeacon, "zbeebeacon", FIELDS, input)
}
