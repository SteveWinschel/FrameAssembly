//! NATS Client Protocol (`nats`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nats` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nats`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "subject",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "replyto",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "queue",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "maxmsgs",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "infojson",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgdata",
        kind: FieldKind::Str,
    },
];

/// Parses a `nats` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nats_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nats, "nats", FIELDS, input)
}
