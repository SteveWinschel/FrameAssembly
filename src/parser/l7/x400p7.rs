//! ITU-T X.413 X.400 P7 MS Access (`x400p7`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `x400p7` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `x400p7`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "srcref",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstref",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tpdusize",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srctsap",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "dsttsap",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "spdu",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "appctx",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "abssyn",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "apduhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `x400p7` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_x400p7_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::X400p7, "x400p7", FIELDS, input)
}
