//! eXpressive Internet Protocol (XIP, 0xC0DE) (`xip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xip` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nxthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hlim",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "xipdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `xip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xip, "xip", FIELDS, input)
}
