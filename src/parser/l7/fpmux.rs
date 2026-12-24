//! Huawei FP Multiplexing Header (`fpmux`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fpmux` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fpmux`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "uid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "extflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `fpmux` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fpmux_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fpmux, "fpmux", FIELDS, input)
}
