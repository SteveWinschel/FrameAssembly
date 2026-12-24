//! ScyllaDB Internal Seastar RPC (`scylla`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `scylla` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `scylla`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "verb",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "timeout",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `scylla` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_scylla_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Scylla, "scylla", FIELDS, input)
}
