//! PPP Van Jacobson Compressed TCP/IP (`vjc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vjc` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vjc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "change",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "conn",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tcpcsum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "deltas",
        kind: FieldKind::Hex,
    },
];

/// Parses a `vjc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vjc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vjc, "vjc", FIELDS, input)
}
