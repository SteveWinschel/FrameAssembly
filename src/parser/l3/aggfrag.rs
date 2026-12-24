//! AGGFRAG / IP-TFS Payload Header (RFC 9347) (`aggfrag`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `aggfrag` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `aggfrag`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "blkoffset",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "datablock",
        kind: FieldKind::Hex,
    },
];

/// Parses a `aggfrag` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_aggfrag_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Aggfrag, "aggfrag", FIELDS, input)
}
