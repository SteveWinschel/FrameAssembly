//! Homa Low-Latency Datacenter Transport (`homa`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `homa` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `homa`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hsport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hdport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "htype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "doff",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hwindow",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "senderid",
        kind: FieldKind::U64,
    },
];

/// Parses a `homa` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_homa_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Homa, "homa", FIELDS, input)
}
