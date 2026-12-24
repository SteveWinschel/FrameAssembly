//! Cisco Web Cache Communication Protocol v2 (WCCP) (`wccp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wccp` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wccp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hereiam",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "iseeyou",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "secopt",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "svctype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "svcid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "svcproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "svcflags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "wcip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "hashrev",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "weight",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "changenum",
        kind: FieldKind::U32,
    },
];

/// Parses a `wccp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wccp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wccp, "wccp", FIELDS, input)
}
