//! SeedLink Seismology Waveform Streaming (`seedlink`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `seedlink` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `seedlink`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "station",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "network",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "selector",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Str,
    },
];

/// Parses a `seedlink` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_seedlink_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Seedlink, "seedlink", FIELDS, input)
}
