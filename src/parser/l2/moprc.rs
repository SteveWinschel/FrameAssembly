//! DEC MOP Remote Console Service (0x6002) (`moprc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `moprc` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `moprc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "moplen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mopfunc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mopres",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mopdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `moprc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_moprc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Moprc, "moprc", FIELDS, input)
}
