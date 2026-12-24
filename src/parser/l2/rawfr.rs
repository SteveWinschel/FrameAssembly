//! Raw Frame Relay over Ethernet (0x6559) (`rawfr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rawfr` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rawfr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dlci",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "fecn",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "becn",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "frnlpid",
        kind: FieldKind::U8,
    },
];

/// Parses a `rawfr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rawfr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rawfr, "rawfr", FIELDS, input)
}
