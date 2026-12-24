//! Xerox Network Systems IDP (XNS) (`xnsidp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xnsidp` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xnsidp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hops",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstnet",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dsthost",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "dstsock",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcnet",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srchost",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "srcsock",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rip",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "echo",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "pep",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "spp",
        kind: FieldKind::Bool,
    },
];

/// Parses a `xnsidp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xnsidp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xnsidp, "xnsidp", FIELDS, input)
}
