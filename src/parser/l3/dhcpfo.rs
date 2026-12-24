//! DHCP Failover Protocol (`dhcpfo`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dhcpfo` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dhcpfo`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "poolreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bndupd",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bndack",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "connect",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "state",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "moff",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timeval",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "xid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "mclt",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "maxunacked",
        kind: FieldKind::U32,
    },
];

/// Parses a `dhcpfo` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dhcpfo_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dhcpfo, "dhcpfo", FIELDS, input)
}
