//! MAVLink v2 Wire Protocol (`0xFD`, UDP 14550) (`mavlink`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mavlink` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mavlink`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "seq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sysid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "compid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "incompat",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "compat",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mavtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "autopilot",
        kind: FieldKind::U8,
    },
];

/// Parses a `mavlink` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mavlink_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mavlink, "mavlink", FIELDS, input)
}
