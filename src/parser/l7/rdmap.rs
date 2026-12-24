//! RFC 5040 / RFC 5041 / RFC 5044 iWARP MPA/DDP/RDMAP protocol (`rdmap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rdmap` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rdmap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tagged",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "last",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ddpver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "qn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "mo",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "stag",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "offset",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "crc",
        kind: FieldKind::Bool,
    },
];

/// Parses a `rdmap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rdmap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rdmap, "rdmap", FIELDS, input)
}
