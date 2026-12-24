//! Samba Cluster TDB Protocol (`ctdb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ctdb` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ctdb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "length",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "magic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "generation",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "destnode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcnode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "immediate",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dbid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ctdb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ctdb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ctdb, "ctdb", FIELDS, input)
}
