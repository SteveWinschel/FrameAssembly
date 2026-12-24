//! AFS/Rx RPC Protocol (`rx`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rx` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rx`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "epoch",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "callnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rxseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serial",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rxtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rxflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "userstatus",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "secindex",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "serviceid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bufspace",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reason",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "abortcode",
        kind: FieldKind::U32,
    },
];

/// Parses a `rx` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rx_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rx, "rx", FIELDS, input)
}
