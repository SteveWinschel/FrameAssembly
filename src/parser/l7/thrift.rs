//! Apache Thrift Binary Protocol (`thrift`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `thrift` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `thrift`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tmsgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tversion",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "methodname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "tseqid",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "call",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "reply",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "exception",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "oneway",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "fieldtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fieldid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "fieldstr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "fieldi32",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "framed",
        kind: FieldKind::Flag,
    },
];

/// Parses a `thrift` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_thrift_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Thrift, "thrift", FIELDS, input)
}
