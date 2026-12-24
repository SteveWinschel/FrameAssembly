//! B.A.T.M.A.N. Layer 3 Mesh Routing (`batman`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `batman` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `batman`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "batttl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "gwflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "gwport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "orig",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "oldorig",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "tq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hnacount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hnaip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "hnamask",
        kind: FieldKind::U8,
    },
];

/// Parses a `batman` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_batman_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Batman, "batman", FIELDS, input)
}
