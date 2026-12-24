//! Lenbrook Service Discovery Protocol (LSDP) (`lsdp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lsdp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lsdp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "count",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "classid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nodeid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "addr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "txtkey",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "txtval",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `lsdp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lsdp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lsdp, "lsdp", FIELDS, input)
}
