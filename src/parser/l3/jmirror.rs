//! Juniper Packet Mirror (JMIRROR) (`jmirror`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `jmirror` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `jmirror`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "interceptid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "innersrcip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "innerdstip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "innerproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "innersport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innerdport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innerdscp",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "innerttl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "innerip6",
        kind: FieldKind::Bool,
    },
];

/// Parses a `jmirror` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_jmirror_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Jmirror, "jmirror", FIELDS, input)
}
