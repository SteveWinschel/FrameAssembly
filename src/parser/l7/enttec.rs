//! ENTTEC DMX-over-Ethernet (ESP) (`enttec`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `enttec` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `enttec`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "head",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "universe",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "startcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datatype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "dmx",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "replytype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nodemac",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nodetype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "switches",
        kind: FieldKind::U8,
    },
];

/// Parses a `enttec` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_enttec_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Enttec, "enttec", FIELDS, input)
}
