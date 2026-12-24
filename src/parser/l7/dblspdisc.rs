//! Dropbox LAN Sync Discovery Protocol (`dblspdisc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dblspdisc` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dblspdisc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hostint",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "displayname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "syncport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "namespaces",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rawjson",
        kind: FieldKind::Str,
    },
];

/// Parses a `dblspdisc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dblspdisc_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dblspdisc, "dblspdisc", FIELDS, input)
}
