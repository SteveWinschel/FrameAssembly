//! HP Printer Job Language (PJL) (`hpjpl`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hpjpl` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hpjpl`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "uel",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "variable",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "value",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "raw",
        kind: FieldKind::Str,
    },
];

/// Parses a `hpjpl` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hpjpl_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hpjpl, "hpjpl", FIELDS, input)
}
