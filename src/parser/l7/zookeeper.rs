//! Apache ZooKeeper Jute Protocol (`zookeeper`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zookeeper` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zookeeper`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pktlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "xid",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "protover",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "lastzxid",
        kind: FieldKind::I64,
    },
    FieldSpec {
        name: "timeout",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::I64,
    },
    FieldSpec {
        name: "path",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "watch",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `zookeeper` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zookeeper_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zookeeper, "zookeeper", FIELDS, input)
}
