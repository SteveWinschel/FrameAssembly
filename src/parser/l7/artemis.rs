//! Apache ActiveMQ Artemis Core Protocol (`artemis`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `artemis` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `artemis`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "length",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ping",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "channelid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "ttlval",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "sessionname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "queue",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "clientid",
        kind: FieldKind::Str,
    },
];

/// Parses a `artemis` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_artemis_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Artemis, "artemis", FIELDS, input)
}
