//! Internet Fibre Channel Protocol (iFCP) (`ifcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ifcp` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ifcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sof",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "eof",
        kind: FieldKind::U32,
    },
];

/// Parses a `ifcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ifcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ifcp, "ifcp", FIELDS, input)
}
