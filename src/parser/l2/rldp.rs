//! Realtek Loop Detection Protocol (RLDP) (`rldp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rldp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rldp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "proto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "authkey",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "loopid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcportnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstportnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "devmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "vlanid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "interval",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U8,
    },
];

/// Parses a `rldp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rldp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rldp, "rldp", FIELDS, input)
}
