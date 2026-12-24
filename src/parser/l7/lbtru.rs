//! 29West LBT Reliable Unicast (`lbtru`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lbtru` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lbtru`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nexthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sqn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "trailsqn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "leadsqn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
];

/// Parses a `lbtru` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lbtru_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lbtru, "lbtru", FIELDS, input)
}
