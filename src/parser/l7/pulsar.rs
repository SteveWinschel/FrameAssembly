//! Apache Pulsar Binary Protocol (`pulsar`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pulsar` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pulsar`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "totalsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cmdsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cmdtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protoversion",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clientver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "topic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "seqid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "cmdpb",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pulsar` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pulsar_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pulsar, "pulsar", FIELDS, input)
}
