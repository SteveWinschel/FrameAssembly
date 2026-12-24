//! Core-Based Trees (CBTv2) Multicast Routing (`cbt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cbt` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cbt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cbtdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `cbt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cbt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cbt, "cbt", FIELDS, input)
}
