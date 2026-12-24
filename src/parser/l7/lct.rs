//! ITU-T H.283 Logical Channel Transport (`lct`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lct` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lct`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ts",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
];

/// Parses a `lct` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lct_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lct, "lct", FIELDS, input)
}
