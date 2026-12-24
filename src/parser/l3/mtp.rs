//! Multicast Transport Protocol (MTP) (`mtp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mtp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mtp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "modifier",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subchan",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcconn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstconn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "accept",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "heartbeat",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "windowval",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "retention",
        kind: FieldKind::U16,
    },
];

/// Parses a `mtp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mtp, "mtp", FIELDS, input)
}
