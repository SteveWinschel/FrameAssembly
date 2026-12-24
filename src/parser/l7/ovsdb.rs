//! Open vSwitch Database Management (OVSDB) (`ovsdb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ovsdb` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ovsdb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rpcid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "dbname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "params",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "result",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "error",
        kind: FieldKind::Str,
    },
];

/// Parses a `ovsdb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ovsdb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ovsdb, "ovsdb", FIELDS, input)
}
