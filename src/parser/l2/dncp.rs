//! PPP DECnet Phase IV Control Protocol (`dncp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dncp` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dncp`.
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
        name: "cplen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "opttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dncp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dncp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dncp, "dncp", FIELDS, input)
}
