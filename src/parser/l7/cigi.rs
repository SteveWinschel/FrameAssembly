//! Common Image Generator Interface v3 (`cigi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cigi` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cigi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "packetid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "packetsize",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dbnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "igmode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "byteorder",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "framecnt",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lastigframe",
        kind: FieldKind::U32,
    },
];

/// Parses a `cigi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cigi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cigi, "cigi", FIELDS, input)
}
