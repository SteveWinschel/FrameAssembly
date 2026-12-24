//! PROFINET Precision Transparent Clock Protocol (`pnptcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pnptcp` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pnptcp`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "frameid",
    kind: FieldKind::U16,
}];

/// Parses a `pnptcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pnptcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pnptcp, "pnptcp", FIELDS, input)
}
