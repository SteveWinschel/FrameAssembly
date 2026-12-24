//! uTorrent Transport Protocol (uTP) (`btutp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `btutp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `btutp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "utptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ext",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "connid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tsus",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tsdiffus",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "wndsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqnr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "acknr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `btutp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_btutp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Btutp, "btutp", FIELDS, input)
}
