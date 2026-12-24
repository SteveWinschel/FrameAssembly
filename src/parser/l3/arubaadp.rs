//! Aruba Discovery Protocol (ADP) (`arubaadp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `arubaadp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `arubaadp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "request",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "reply",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "apmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "switchip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "domain",
        kind: FieldKind::Str,
    },
];

/// Parses a `arubaadp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_arubaadp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Arubaadp, "arubaadp", FIELDS, input)
}
