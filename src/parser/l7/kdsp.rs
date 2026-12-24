//! Kismet Drone/Server Protocol (`kdsp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `kdsp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `kdsp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "kdspver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serverver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "strflags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "message",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "freq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "signal",
        kind: FieldKind::I16,
    },
    FieldSpec {
        name: "noise",
        kind: FieldKind::I16,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::U16,
    },
];

/// Parses a `kdsp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_kdsp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Kdsp, "kdsp", FIELDS, input)
}
