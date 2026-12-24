//! Dynamic Link Exchange Protocol (DLEP) (`dlep`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dlep` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dlep`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "discovery",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "offer",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "init",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "heartbeat",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "terminate",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "destup",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "metrics",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "peer",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "macaddr",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "mdr",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "latency",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "interval",
        kind: FieldKind::U32,
    },
];

/// Parses a `dlep` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dlep_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dlep, "dlep", FIELDS, input)
}
