//! Simple Key-Management for IP (SKIP) (`skipproto`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `skipproto` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `skipproto`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "kijalg",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "kpalg",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "miralg",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nsid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ndid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nxthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mkid",
        kind: FieldKind::Hex,
    },
];

/// Parses a `skipproto` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_skipproto_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Skipproto, "skipproto", FIELDS, input)
}
