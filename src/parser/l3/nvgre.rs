//! Network Virtualization Using GRE (NVGRE) (`nvgre`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nvgre` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nvgre`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "vsid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "flowid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "innerframe",
        kind: FieldKind::Hex,
    },
];

/// Parses a `nvgre` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nvgre_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nvgre, "nvgre", FIELDS, input)
}
