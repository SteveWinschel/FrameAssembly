//! Wrapped Encapsulating Security Payload (WESP) (`wesp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wesp` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wesp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nxthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "wespflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "spi",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
];

/// Parses a `wesp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wesp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wesp, "wesp", FIELDS, input)
}
