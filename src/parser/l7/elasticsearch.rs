//! Elasticsearch Binary Transport (`elasticsearch`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `elasticsearch` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `elasticsearch`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "statusflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "isresponse",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "iserror",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clustername",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nodename",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nodeid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "action",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `elasticsearch` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_elasticsearch_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Elasticsearch, "elasticsearch", FIELDS, input)
}
