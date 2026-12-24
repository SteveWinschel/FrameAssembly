//! Pragmatic General Multicast (PGM) (`pgm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pgm` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pgm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "spm",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "odata",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rdata",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "nak",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ncf",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "optflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "gsi",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "tsdu",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "trail",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lead",
        kind: FieldKind::U32,
    },
];

/// Parses a `pgm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pgm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pgm, "pgm", FIELDS, input)
}
