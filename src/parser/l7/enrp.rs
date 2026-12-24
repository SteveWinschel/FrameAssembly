//! Endpoint Handlespace Redundancy Protocol (`enrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `enrp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `enrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "replyreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "senderid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "receiverid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "paramtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ipv4addr",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "transportport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "transportuse",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "causecode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "causeinfo",
        kind: FieldKind::Hex,
    },
];

/// Parses a `enrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_enrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Enrp, "enrp", FIELDS, input)
}
