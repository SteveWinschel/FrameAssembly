//! Kontiki Delivery Protocol (`kdp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `kdp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `kdp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "xmlbody",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "encrypted",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "frag",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "acknum2",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "channelid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nodeid",
        kind: FieldKind::Str,
    },
];

/// Parses a `kdp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_kdp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Kdp, "kdp", FIELDS, input)
}
