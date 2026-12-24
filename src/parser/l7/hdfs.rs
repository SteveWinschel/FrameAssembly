//! Apache Hadoop HDFS RPC (`hdfs`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hdfs` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hdfs`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "authtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "filename",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "owner",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "group",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "blocksize",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "replication",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
];

/// Parses a `hdfs` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hdfs_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hdfs, "hdfs", FIELDS, input)
}
