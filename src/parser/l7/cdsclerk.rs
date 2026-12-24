//! DCE CDS Clerk Server Calls (`cdsclerk`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cdsclerk` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cdsclerk`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ifuuid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ifver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "opnum",
        kind: FieldKind::U16,
    },
];

/// Parses a `cdsclerk` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cdsclerk_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cdsclerk, "cdsclerk", FIELDS, input)
}
