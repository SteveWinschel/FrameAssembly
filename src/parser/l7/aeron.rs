//! Aeron Reliable UDP Messaging Transport (`aeron`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `aeron` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `aeron`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "framelen",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "termoffset",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "termid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::I64,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `aeron` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_aeron_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Aeron, "aeron", FIELDS, input)
}
