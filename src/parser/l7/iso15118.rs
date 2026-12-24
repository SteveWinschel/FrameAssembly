//! ISO 15118 V2GTP & SDP (`iso15118`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iso15118` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iso15118`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "v2gver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "invver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "paytype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "secproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "transproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seccip",
        kind: FieldKind::Ipv6,
    },
    FieldSpec {
        name: "seccport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "exidata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `iso15118` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iso15118_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iso15118, "iso15118", FIELDS, input)
}
