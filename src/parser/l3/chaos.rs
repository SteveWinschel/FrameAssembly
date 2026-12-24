//! Chaosnet (CHAOS) (`chaos`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `chaos` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `chaos`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fwdcnt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bytecnt",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstidx",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcidx",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pktnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ackpkt",
        kind: FieldKind::U16,
    },
];

/// Parses a `chaos` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_chaos_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Chaos, "chaos", FIELDS, input)
}
