//! Interlink Protocol (`interlink`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `interlink` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `interlink`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reqack",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "incackport",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "blocktype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "blockver",
        kind: FieldKind::U8,
    },
];

/// Parses a `interlink` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_interlink_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Interlink, "interlink", FIELDS, input)
}
