//! Internet Protocol Detail Record (IPDR/SP) (`ipdr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipdr` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipdr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "keepalive",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "connect",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "connectresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "disconnect",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "sessionstart",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "sessionstop",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "template",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "dataack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ipdr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipdr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipdr, "ipdr", FIELDS, input)
}
