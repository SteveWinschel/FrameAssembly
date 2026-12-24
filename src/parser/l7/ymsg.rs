//! Yahoo! Messenger Protocol (YMSG) (`ymsg`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ymsg` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ymsg`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ymsgver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "vendor",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "service",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sender",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "recipient",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgtext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "challenge",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "pairkey",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pairval",
        kind: FieldKind::Str,
    },
];

/// Parses a `ymsg` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ymsg_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ymsg, "ymsg", FIELDS, input)
}
