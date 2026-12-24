//! HashiCorp Serf / Consul SWIM Gossip (`serf`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `serf` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `serf`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "node",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "incarnation",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "portnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "raw",
        kind: FieldKind::Hex,
    },
];

/// Parses a `serf` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_serf_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Serf, "serf", FIELDS, input)
}
