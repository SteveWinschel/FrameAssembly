//! Aggregate Server Access Protocol (RSerPool ASAP) (`asap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `asap` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `asap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reg",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "dereg",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "regresp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "hres",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "keepalive",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "poolhandle",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "peid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "peip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "peport",
        kind: FieldKind::U16,
    },
];

/// Parses a `asap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_asap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Asap, "asap", FIELDS, input)
}
