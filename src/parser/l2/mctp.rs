//! DMTF DSP0236 Management Component Transport Protocol (MCTP) base transport over LINUX_SLL2 (`ARPHRD_MCTP = 290`, `ETH_P_MCTP = 0x00FA`) (`mctp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mctp` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mctp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dsteid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srceid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "som",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "eom",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pktseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "to",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "tag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ic",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
];

/// Parses a `mctp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mctp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mctp, "mctp", FIELDS, input)
}
