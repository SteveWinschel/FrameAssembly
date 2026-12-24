//! Stateless Transport Tunneling (STT) (`stt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `stt` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `stt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sttflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "l4offset",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sttmss",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sttvlan",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sttpcp",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "contextid",
        kind: FieldKind::U64,
    },
];

/// Parses a `stt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_stt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Stt, "stt", FIELDS, input)
}
