//! Amateur Radio BPQ AX.25 over Ethernet (0x08FF) (`bpq`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bpq` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bpq`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "bpqlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstcall",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "srccall",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "axpid",
        kind: FieldKind::U8,
    },
];

/// Parses a `bpq` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bpq_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bpq, "bpq", FIELDS, input)
}
