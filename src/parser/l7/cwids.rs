//! Cisco Wireless IDS Capture Protocol (`cwids`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cwids` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cwids`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "origlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "caplen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "wlanframe",
        kind: FieldKind::Hex,
    },
];

/// Parses a `cwids` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cwids_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cwids, "cwids", FIELDS, input)
}
