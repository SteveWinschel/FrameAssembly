//! PPP Bandwidth Allocation Control Protocol (`bacp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bacp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bacp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "favoredpeer",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "optdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `bacp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bacp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bacp, "bacp", FIELDS, input)
}
