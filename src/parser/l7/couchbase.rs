//! Couchbase Binary Protocol (Memcached Extended) (`couchbase`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `couchbase` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `couchbase`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "keyname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "valuebytes",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "extrashex",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "datatype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vbucket",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "statuscode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "opaque",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cas",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "expiration",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "docflags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "keylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bodylen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "selectbucket",
        kind: FieldKind::Flag,
    },
];

/// Parses a `couchbase` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_couchbase_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Couchbase, "couchbase", FIELDS, input)
}
