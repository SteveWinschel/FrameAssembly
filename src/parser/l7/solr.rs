//! Apache Solr HTTP Query/Update API (`solr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `solr` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `solr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "core",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "handler",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "query",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rows",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "start",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "wt",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
];

/// Parses a `solr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_solr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Solr, "solr", FIELDS, input)
}
