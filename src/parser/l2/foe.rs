//! File Access over EtherCAT (FoE) (`foe`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `foe` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `foe`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "adp",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ado",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mbprio",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mbcnt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "wkc",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "foedata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `foe` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_foe_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Foe, "foe", FIELDS, input)
}
