//! Hazelcast Wire Protocol (`hzlcst`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hzlcst` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hzlcst`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "keylen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "vallen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "operation",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "blockid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "threadid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "callid",
        kind: FieldKind::I64,
    },
    FieldSpec {
        name: "mapname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "resptype",
        kind: FieldKind::U8,
    },
];

/// Parses a `hzlcst` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hzlcst_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hzlcst, "hzlcst", FIELDS, input)
}
