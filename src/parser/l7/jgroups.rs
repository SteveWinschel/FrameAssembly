//! JGroups Cluster Messaging Protocol (`jgroups`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `jgroups` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `jgroups`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "jgver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgcount",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hdrid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcuuid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "cluster",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `jgroups` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_jgroups_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Jgroups, "jgroups", FIELDS, input)
}
