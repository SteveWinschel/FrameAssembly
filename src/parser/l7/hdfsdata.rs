//! Apache Hadoop HDFS Data Transfer (`hdfsdata`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hdfsdata` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hdfsdata`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "blockid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "genstamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "startoffset",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "blocklen",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "clientid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checksumtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "chunksize",
        kind: FieldKind::U32,
    },
];

/// Parses a `hdfsdata` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hdfsdata_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hdfsdata, "hdfsdata", FIELDS, input)
}
