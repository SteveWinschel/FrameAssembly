//! Xerox PARC Universal Packet (PUP) (`pup`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pup` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pup`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "puplen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pupid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstnet",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dsthost",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstsock",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcnet",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srchost",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcsock",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
];

/// Parses a `pup` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pup_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pup, "pup", FIELDS, input)
}
