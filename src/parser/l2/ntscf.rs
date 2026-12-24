//! IEEE 1722 Non-Time-Synchronous Control Format (`ntscf`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ntscf` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ntscf`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ntscf` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ntscf_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ntscf, "ntscf", FIELDS, input)
}
