//! iPerf2 Packet Data (`iperf2`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iperf2` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iperf2`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "sec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "usec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "numthreads",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clientport",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "buflen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bandwidth",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "amount",
        kind: FieldKind::I32,
    },
];

/// Parses a `iperf2` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iperf2_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iperf2, "iperf2", FIELDS, input)
}
