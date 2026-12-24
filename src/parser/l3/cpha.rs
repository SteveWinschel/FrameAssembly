//! Check Point High Availability Protocol (CPHA) (`cpha`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cpha` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cpha`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clusterid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "memberid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "state",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seed",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ifnum",
        kind: FieldKind::U16,
    },
];

/// Parses a `cpha` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cpha_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cpha, "cpha", FIELDS, input)
}
