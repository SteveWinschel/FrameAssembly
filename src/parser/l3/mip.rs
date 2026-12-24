//! Mobile IPv4 Registration (RFC 5944) (`mip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mip` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "regreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "regrep",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "simult",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bcast",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "decaps",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "minenc",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "grebit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "revtunnel",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "lifetime",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "homeaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "homeagent",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "careof",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
];

/// Parses a `mip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mip, "mip", FIELDS, input)
}
