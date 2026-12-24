//! Transport Adapter Layer Interface (RFC 3094) (`tali`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tali` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tali`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sync",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msulen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tali` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tali_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tali, "tali", FIELDS, input)
}
