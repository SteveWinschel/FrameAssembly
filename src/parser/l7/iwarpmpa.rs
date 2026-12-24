//! iWARP MPA (`iwarpmpa`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iwarpmpa` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iwarpmpa`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "isreply",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "marker",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "crc",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rejected",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "enhanced",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "revision",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ird",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ord",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "privdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `iwarpmpa` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iwarpmpa_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iwarpmpa, "iwarpmpa", FIELDS, input)
}
