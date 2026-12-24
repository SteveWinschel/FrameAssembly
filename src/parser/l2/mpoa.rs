//! ATM MPOA over Ethernet (0x884C) (`mpoa`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mpoa` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mpoa`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tag",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mpoadata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `mpoa` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mpoa_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mpoa, "mpoa", FIELDS, input)
}
