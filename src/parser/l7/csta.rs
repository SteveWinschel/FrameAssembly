//! ECMA-269/323/354 CSTA XML over TCP (`csta`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `csta` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `csta`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cstaversion",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "invokeid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "xmlbody",
        kind: FieldKind::Str,
    },
];

/// Parses a `csta` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_csta_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Csta, "csta", FIELDS, input)
}
