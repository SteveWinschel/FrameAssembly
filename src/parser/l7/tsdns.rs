//! TeamSpeak 3 DNS (TSDNS) (`tsdns`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tsdns` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tsdns`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "domain",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Str,
    },
];

/// Parses a `tsdns` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tsdns_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tsdns, "tsdns", FIELDS, input)
}
