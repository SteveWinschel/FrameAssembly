//! GDB Remote Serial Protocol (`gdb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gdb` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gdb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ackchar",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::Str,
    },
];

/// Parses a `gdb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gdb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gdb, "gdb", FIELDS, input)
}
