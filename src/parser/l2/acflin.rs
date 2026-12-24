//! IEEE 1722 ACF LIN (`acflin`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `acflin` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `acflin`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "busid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgts",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "busdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "linid",
        kind: FieldKind::U8,
    },
];

/// Parses a `acflin` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_acflin_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Acflin, "acflin", FIELDS, input)
}
