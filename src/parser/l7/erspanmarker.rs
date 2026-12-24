//! Cisco ERSPAN Type III Marker Packet (`erspanmarker`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `erspanmarker` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `erspanmarker`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ssid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "granularity",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "utcoffset",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "asicts",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "utcsec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "utcusec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
];

/// Parses a `erspanmarker` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_erspanmarker_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Erspanmarker, "erspanmarker", FIELDS, input)
}
