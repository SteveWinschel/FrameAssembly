//! Inter-Domain Routing Protocol (ISO/IEC 10747 IDRP) (`idrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `idrp` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `idrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pdulen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "acknum32",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "coffset",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "validation",
        kind: FieldKind::Hex,
    },
];

/// Parses a `idrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_idrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Idrp, "idrp", FIELDS, input)
}
