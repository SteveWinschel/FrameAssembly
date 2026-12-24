//! Erlang Port Mapper Daemon (`epmd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `epmd` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `epmd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "result",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "portno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nodetype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protocol",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "disthigh",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "distlow",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nodename",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "creation",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "edata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `epmd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_epmd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Epmd, "epmd", FIELDS, input)
}
