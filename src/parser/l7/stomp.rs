//! STOMP 1.2 Messaging Protocol (`stomp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `stomp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `stomp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "destination",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "subid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ackmode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "contenttype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "acceptver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "receipt",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `stomp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_stomp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Stomp, "stomp", FIELDS, input)
}
