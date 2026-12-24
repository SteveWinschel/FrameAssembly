//! Cannelloni CAN-over-UDP (`cannelloni`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cannelloni` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cannelloni`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "canver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "count",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "canid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "canlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "canflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "candata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `cannelloni` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cannelloni_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cannelloni, "cannelloni", FIELDS, input)
}
