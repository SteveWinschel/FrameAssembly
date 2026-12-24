//! ZVT Kassenschnittstelle (German POS EFT) (`zvt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zvt` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zvt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ccrc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "aprc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `zvt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zvt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zvt, "zvt", FIELDS, input)
}
