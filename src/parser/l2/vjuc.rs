//! PPP Van Jacobson Uncompressed TCP/IP (`vjuc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vjuc` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vjuc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "conn",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `vjuc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vjuc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vjuc, "vjuc", FIELDS, input)
}
